# FortiSIEM Platform Guide

> Part of the SIEM Platforms section of SOC & SIEM Fundamentals. This guide explains how FortiSIEM works — its Supervisor/Worker/Collector architecture, its CMDB-first design, XML parsers, subpattern rules and incidents — and shows the same three detections used across this section (brute force → success, shadow-copy deletion, threat-intelligence IP match) written the FortiSIEM way. The companion rule pack is [FortiSIEM rules](../../rules/fortisiem.md).

**Last verified: 2026-12** (against Fortinet's FortiSIEM 7.6.x documentation at docs.fortinet.com). Items that change between releases are tagged *(verify current)* and collected in "Things that change" at the end.

**At a glance**

- **Deployment:** on-premises virtual or hardware appliances (Supervisor, Workers, Collectors), public-cloud VMs, or the FortiSIEM Cloud SaaS service *(verify current)*.
- **Data model:** parsed event attributes plus an `eventType` normalization key, enriched at ingest from a discovered CMDB of devices, applications and business services.
- **Detection language:** GUI-built rules made of one or more **subpatterns** (filter + aggregation + group-by + time window) combined with AND / FOLLOWED_BY / NOT relationships; matches generate **incidents**.

**Where it shines.** FortiSIEM is a SIEM and an availability/performance monitor in one system. Its differentiator is the CMDB: discovery builds an inventory of devices, topology and business services, so a rule can ask not just "what happened?" but "what happened, on what kind of device, owned by which business service, at what criticality?" That context makes triage faster and lets detections be written against asset roles instead of raw IP lists. Native multi-tenancy (Service Provider edition) makes it popular with MSSPs, and estates already running FortiGate/FortiEDR get Security Fabric integration without extra plumbing.

**Where it hurts.** The CMDB is a dependency, not a free gift: stale discovery, wrong device types or missing credentials quietly degrade detection quality, because rules and reports trust the CMDB. The GUI-first rule model is approachable but harder to version-control and review as code than a text detection language. Parser and rule XML details are less publicly documented than some rivals', so custom parser work leans on the built-in test tool and Fortinet's parser specification. Finally, licensing counts discovered/monitored devices as well as EPS, so enthusiastic discovery can grow the bill before it grows the value (see §2).

## 1. Architecture & deployment models

FortiSIEM has four node types *(verify current)*: **Supervisor**, **Worker**, **Collector**, and — for multi-instance management — **Manager**. Understanding which node does what explains most FortiSIEM behaviour.

- **Supervisor.** The brain and the front door: the web GUI, the CMDB, user/role management, rule and report definitions, incident management, and coordination of the cluster. Analysts live here.
- **Workers.** Scale-out nodes that share parsing, analytics, rule evaluation and query load with the Supervisor. In ClickHouse deployments Workers also take ClickHouse roles (Keeper, Data or Query nodes — see storage below).
- **Collectors.** The remote-site and tenant workhorses. A Collector sits near the log sources, receives syslog and agent traffic, runs discovery and performance-monitoring jobs, parses and compresses events, buffers them if the uplink drops, and forwards them securely to the Supervisor/Worker cluster. In multi-tenant deployments each organization typically has its own Collector(s), which is also how tenant data separation is enforced at ingest.
- **Agents.** Windows and Linux agents installed on servers/endpoints. They collect local event logs and files, run monitoring templates (CPU, services, processes, file-integrity checks), and feed the UEBA telemetry pipeline (see §8). Agentless collection via WMI/OMI, SSH or SNMP from a Collector is the alternative.

```mermaid
flowchart LR
    subgraph Sources
        WIN[Windows servers<br/>agents / WMI]
        LIN[Linux servers<br/>agents / syslog / SSH]
        NET[Firewalls, switches<br/>syslog / NetFlow / SNMP]
        CLOUD[Cloud & SaaS<br/>API pulls]
    end
    subgraph Site["Remote site / tenant"]
        COL[Collector<br/>discovery, parsing,<br/>buffering, monitoring]
    end
    subgraph Core["Central cluster (one data centre)"]
        SUP[Supervisor<br/>GUI, CMDB, rules,<br/>incidents]
        WRK[Workers<br/>parsing, analytics,<br/>ClickHouse data/query]
    end
    WIN --> COL
    LIN --> COL
    NET --> COL
    CLOUD --> COL
    COL -->|compressed, secure upload| WRK
    SUP <--> WRK
    SUP --> GUI[Analyst GUI /<br/>Incident Explorer]
```

**Deployment shapes.** A small estate runs an **all-in-one** Supervisor (single virtual appliance). Larger estates run a **cluster**: one Supervisor (optionally HA-paired, see below), Workers sized to the EPS and retention target, and Collectors per site or tenant. At install time you choose the **Enterprise** deployment type (single organization) or **Service Provider** (multi-tenant, organizations) — this choice is expensive to revisit, so it is a Phase 0 decision (§13).

**Event storage.** The online event database has four documented choices in 7.x *(verify current)*:

| Backend | Status | Notes |
|---|---|---|
| **ClickHouse** | Recommended for most deployments; the current default for new installs | Columnar store; Workers act as Keeper/Data/Query nodes; design shard count for lifetime peak EPS; replicas give node-failure resilience |
| EventDB on local disk | Supported | Simpler small installs |
| EventDB on NFS | Supported (also the archive tier) | Fortinet's own guidance is to prefer growing ClickHouse storage over adding an NFS archive where possible |
| Elasticsearch | Supported | External cluster you operate *(verify current support posture)* |

Archive storage (EventDB on NFS or HDFS) holds older events beyond online retention. The practical sizing drivers are the same as every SIEM — EPS, retention days, and query concurrency — but ClickHouse adds one FortiSIEM-specific decision: **shard count is a design-for-the-future choice**, because re-sharding later is painful. Size shards for the maximum EPS you expect over the system's life, and choose replicas (1 = no redundancy, 2 = survives one node loss, 3 = survives two) by resilience requirement.

**Versions.** The current release line is **7.x**; as of this guide's verification date the documentation set is at **7.6.1** *(verify current minor before citing)*. Content updates (parsers, rules, device support) ship separately from platform releases, so a 7.6 system can still receive fresh parser/rule content — check both numbers when troubleshooting "my parser doesn't exist".

**FortiSIEM Cloud** is the SaaS form: Fortinet hosts the Supervisor/Worker tier, you deploy Collectors and agents, and licensing shifts to compute/storage units (§2) *(verify current)*. The detection model — CMDB, parsers, subpattern rules, incidents — is the same product, which is why this guide treats Cloud as a deployment option rather than a different platform.

**High availability.** Supervisor HA has evolved across versions (manual-failover and automated variants) *(verify current)*; Workers and ClickHouse replicas provide data-tier resilience. Keep Supervisor, Workers, Keepers and storage in one data centre on a high-performance LAN — this is a documented requirement, not a suggestion — and put Collectors at the sites.

> **Interview angle:** "Supervisor vs Worker vs Collector?" — Supervisor = GUI, CMDB and coordination; Workers = scale-out parsing/analytics/storage; Collectors = site-local collection, discovery, monitoring and buffered forwarding. If you can place each function on the right node, most FortiSIEM sizing questions answer themselves.

## 2. Licensing & cost model

No prices here — but *how* FortiSIEM is metered decides what surprises you later. Every claim in this section is *(verify current)*; licensing models change.

FortiSIEM licensing is **not based on storage**: you may store and query what your hardware holds. The metered quantities are *(verify current)*:

- **Devices** — the number of devices FortiSIEM monitors or receives logs from. The CMDB can hold unlimited devices, but only licensed ones are "Managed"; the rest are "Unmanaged" and are not monitored.
- **Aggregate EPS** — events per second across all entry nodes, calculated over a rolling 3-minute window and allocated dynamically by the Supervisor to each Collector/Worker. Each Collector keeps a guaranteed EPS floor.
- **Agents and UEBA** — Windows/Linux agents and UEBA telemetry are licensed add-ons; an agent licence typically requires a device/endpoint licence underneath it.
- **IOC service** — the FortiGuard IOC feed (§7) is a subscription add-on.
- **Collectors/HA/Manager** — collector counts and high-availability/multi-instance features may carry their own licensing depending on model.

Newer models exist alongside the classic device+EPS scheme: a **GB-per-day** subscription model, **FortiSIEM Cloud** licensing by compute units plus online/archive storage, and an **MSSP pay-as-you-go** programme billed in arrears on devices/agents/UEBA *(verify current — models are mutually exclusive)*.

**The discovery trap** is the one to remember: discovery is enthusiastic. Point it at a /16 and it will find printers, forgotten VMs and test boxes. Every device you then *manage* consumes device licence, and every chatty source consumes EPS. The documented behaviour softens the blow — over-licence discoveries land in the CMDB as Unmanaged rather than breaking anything — but the workflow lesson stands: **discover broadly, manage deliberately**. Stage discovery by subnet, review the Unmanaged list, and promote devices to Managed in priority order (§13). The second trap is EPS composition: performance-monitoring jobs and verbose debug logging can dwarf security events. Measure EPS by source category in week one, and filter noise at the source or Collector, not after it has eaten the licence.

## 3. Integration mechanisms

FortiSIEM collects four ways — syslog push, agent, agentless pull (WMI/OMI, SSH, SNMP, JDBC, API) and flow — and because it is also a performance monitor, collection includes availability/performance polling alongside security logs. The table is the working map; the paragraphs after it cover the parts that bite.

| Source category | Mechanism | Protocol / notes | Gotchas |
|---|---|---|---|
| Windows servers/endpoints | FortiSIEM Windows agent, or agentless WMI/OMI pull from a Collector; Windows Event Forwarding into a Collector is also used | Agent runs monitoring templates (event logs, services, FIM, UEBA telemetry) | WMI pull needs credentials and DCOM/WinRM reachability; agents need lifecycle management (upgrade waves) |
| Linux/Unix | Linux agent, rsyslog/syslog forwarding, SSH pull for metrics | SNMP also available for host metrics | rsyslog templates must preserve original timestamps/hostnames |
| Network & firewall (incl. FortiGate) | Syslog (UDP/TCP, TLS where supported), SNMP traps/polling, NetFlow/sFlow/J-Flow | FortiGate integrates natively via syslog + Fabric APIs | UDP syslog loss under burst; use TCP/TLS or a local Collector buffer for critical sources |
| Cloud IaaS (AWS/Azure/GCP) | API pulls from Collector/Supervisor (CloudTrail, Activity Log, etc.) | Scheduled pulls with cloud credentials/roles | Pull intervals create detection latency; watch API quotas |
| SaaS / IdP (M365, Entra ID, Okta) | API pulls (audit/sign-in logs) | Vendor-specific connectors *(verify current list)* | Token/secret expiry silently stops collection — monitor source health |
| EDR (FortiEDR, third-party) | Syslog/API forwarding of detections | FortiEDR has Fabric integration | EDR detections and raw telemetry are different feeds; decide which you ingest |
| Email security | Syslog/API from gateways and mail platforms | Parser coverage varies by vendor | Message-trace data is high-volume; scope before ingesting |
| Databases / apps | JDBC pulls, file collection, custom syslog | Agent or Collector file monitoring | Application logs need custom parsers (§4) more often than infrastructure logs |

**Agents and monitoring templates.** A FortiSIEM agent is not just a log shipper: a *monitoring template* defines what it watches — which event logs and channels, which services and processes, file-integrity targets, performance counters. Templates are assigned to device groups, so "all domain controllers get the DC template" is a CMDB-group decision. This is where CMDB quality first pays or costs you: a server in the wrong group gets the wrong template and quietly misses the events your rules expect.

**Agentless pulls.** Collectors can pull Windows events and performance data over WMI/OMI, Linux metrics over SSH, and device data over SNMP, using stored credentials (§4's CMDB section covers credential hygiene). Agentless is fast to deploy and avoids endpoint change control, but it polls: expect minutes-level latency and credential sprawl. Agents push and buffer locally, which suits laptops and unreliable links.

**Flows.** NetFlow/sFlow/J-Flow records land as traffic-flow events (`phEventCategory` = 4, §4) and feed both security rules (large transfers, beaconing) and performance views. Flow volume is the classic EPS surprise — sample deliberately.

**Availability & performance monitoring** is a first-class citizen: ICMP/SNMP/service checks, CPU/memory/interface metrics, and business-service roll-ups. For a SOC this matters because "the log source died" and "the service died" arrive in the same console, and because performance baselines (a host's normal outbound volume) enrich security rules. It also means FortiSIEM incidents include availability and performance categories, not only security — triage queues must be scoped accordingly (§6).

**Source-health monitoring** closes the loop: rules and reports should alert when a critical source stops sending (an absence rule, §5). A SIEM that cannot tell you it has gone blind is a liability, whatever the platform.

## 4. Parsing & normalization

FortiSIEM normalization has two layers: every event is parsed into **event attributes** (named fields such as `user`, `srcIpAddr`, `hostName`, `deviceTime`), and the parser stamps an **`eventType`** — the normalization key that rules and reports match on. A Windows failed logon becomes `eventType = Win-Security-4625` *(verify the exact string in your tenant's Event Types list — naming follows this vendor-channel-ID pattern)* with attributes for the account, source IP, logon type and failure reason. Event types are also organized into **event-type groups** (for example, all authentication-failure types), so a rule can match "any logon failure" across vendors by group instead of enumerating forty eventTypes. That group mechanism is FortiSIEM's answer to vendor-neutral rules.

**System attributes (`ph*`).** Every event carries FortiSIEM-stamped attributes. The three you will meet constantly, with spellings verified against the 7.6 Event Data Model:

| Attribute | Meaning |
|---|---|
| `phRecvTime` | Timestamp (epoch seconds) when the parser ingested the event, from NTP. **FortiSIEM analytics use this time**, not the device clock — remember this when a device clock drifts |
| `phCustId` | Organization/tenant ID. In an Enterprise (single-tenant) install it is `1`; in Service Provider installs it separates tenants in every event |
| `phEventCategory` | System category: 0 = external device events, 1 = FortiSIEM incidents, 2 = audit, 3 = system, 4 = traffic flow (NetFlow/sFlow), 5 = internal health, 6 = performance/availability/change monitoring |

Other base attributes include `eventId`, `eventType`, `eventName`, `eventSeverity` (0–10) and `eventSeverityCat` (Low/Medium/High), plus reporting-device fields. The practical lesson: because analytics run on `phRecvTime`, **NTP discipline on Collectors and devices is a detection-correctness issue**, not housekeeping. A Collector clock five minutes fast will smear every time-windowed rule that touches its events.

**The 4625 example.** A raw Windows Security 4625 (failed logon) arrives via agent or WMI. After parsing, the attributes a rule author actually uses look like:

```text
eventType      = Win-Security-4625        (verify current string in your tenant)
user           = svc-backup               (target account)
srcIpAddr      = 203.0.113.44             (source of the attempt)
hostName       = FS-01                    (target host)
logonType      = 3                        (network logon)
phRecvTime     = <ingest epoch>
phCustId       = 1
phEventCategory= 0
```

Compare this with the same event in the other platforms (shared guide, common concepts B): UDM puts the account under `target.user`, QRadar maps to a QID and category, Wazuh decodes `win.*` fields. FortiSIEM's distinguishing move is what happens next: the event is **enriched from the CMDB** — the target host's device type, criticality, owner and business service are available to rules and incident views without a lookup table you maintain by hand.

**CMDB & discovery — the engine under the enrichment.** Discovery jobs run from Collectors/Supervisor over **SNMP, WMI/OMI, SSH and vendor APIs**, using stored **access credentials**, on schedules you define. Discovery populates device identity (hostname, IPs, MACs), hardware/software inventory, interfaces, running services, topology links, and — with your curation — business-service membership and criticality. Three operational rules:

1. **Credentials are privileged.** Discovery needs read-capable accounts on many systems. Use dedicated, least-privilege, rotated service accounts per protocol/segment; never a domain admin "to make it work". Audit who can view stored credentials.
2. **Schedules are a freshness dial.** Daily discovery of server subnets and weekly of user subnets is a sane start; new-device detection should also trigger from first-seen log sources so an undiscovered device sending logs is visible immediately.
3. **CMDB quality *is* detection quality.** A rule that fires "on a critical server" reads criticality from the CMDB. If discovery misclassifies a domain controller as a generic Windows host, or a decommissioned server lingers as critical, the rule misfires in both directions — missed pages and false pages. Budget CMDB review time in Phase 2 (§13): device-type overrides, duplicate merges, business-service mapping, and criticality sign-off by asset owners.

> **Interview angle:** "Why does CMDB matter for detection?" — Because FortiSIEM rules can condition on device type, criticality and business service, not just event fields. That turns "10 failures anywhere" into "10 failures against a tier-1 identity server", which is a different severity, a different queue, and a different page. The cost: your detections inherit your inventory's accuracy.

**Custom parsers (XML).** When a source has no built-in parser, or a field you need is not extracted, you write or clone an XML parser. The structure (verified against the 7.6 parser specification) is:

- `<patternDefinitions>` — named regex building blocks (your own plus built-in `gPat*` patterns).
- `<eventFormatRecognizer>` — the regex a log must match for this parser to claim it. Parsers are tried top-to-bottom in **Admin > Device Support > Parsers**, so recognizer specificity and parser order both matter.
- `<parsingInstructions>` — the extraction logic: `switch`/`case`/`when` branching, collect-and-set functions, and `setEventAttribute` assignments.

The workhorse functions are `collectFieldsByRegex` (regex extraction into attributes), `collectFieldsByKeyValuePair` / `collectAndSetAttrByKeyValuePair` (key=value extraction with `attrKeyMap` mappings), positional/CSV/JSON/XPath variants for structured logs, and `setEventAttribute` to stamp constants or computed values — including the `eventType` itself, often built conditionally with `<when test="...">` branches. A minimal illustrative fragment:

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

**Parser test tool.** The GUI parser editor lets you paste sample raw logs and see the parsed attributes before deploying — use it for every change, with both a "good" sample and edge cases (missing fields, IPv6, quoted values with spaces). Then validate end-to-end: send the log through a Collector, confirm the event lands with the expected `eventType`, and confirm a test rule fires. Parser changes are detection changes; treat them with the same review discipline.

## 5. Detection language

A FortiSIEM **rule** is built from one or more **subpatterns**. Each subpattern is a self-contained query over events:

- a **filter** (eventType or event-type group, plus attribute conditions — equality, regex, list membership, CMDB conditions);
- an **aggregation** (count of matched events, distinct count, sum, average, and similar);
- a **group-by** (the attributes that define one correlation bucket — for example user + source IP);
- a **time window** (the interval over which the aggregation is evaluated; the documented minimum interval is 120 seconds *(verify current)*).

Subpatterns are then combined with relationship operators:

| Operator | Meaning | Typical use |
|---|---|---|
| `AND` | Both subpatterns match (within the rule window) | Failures *and* a lockout |
| `FOLLOWED_BY` | Subpattern A matches, then B matches after it | Failure burst → success (U1) |
| `NOT` / `AND-NOT` | A matches and B does not | Logon success with no preceding MFA event |
| `NOT_FOLLOWED_BY` | A matches and B does not occur after it | Backup job started but never completed |

When the combined condition holds, the rule generates an **incident** (§6) with attributes you define: title, severity, category, target, and which subpattern attributes (user, source IP, host) are copied into the incident for the analyst. Rules also support **exceptions** (suppress known-benign matches) and **clear conditions** (when the incident auto-clears, §6), and a **rule test** facility to preview matches against recent events before activation. FortiSIEM ships hundreds of system rules *(verify current count)*; treat them as starting points to clone and tune, not as a finished detection programme.

**Rule types worth naming** — FortiSIEM expresses all of these through the same subpattern machinery:

1. **Threshold/aggregation** — count ≥ N per group-by in a window (brute force, spraying).
2. **Sequence** — A FOLLOWED_BY B (U1; also "MFA denied repeatedly, then approved").
3. **Absence** — an expected event does not occur: a heartbeat subpattern with a NOT relationship, or a "job started NOT_FOLLOWED_BY job completed" pair (silent-source and backup-failure detection).
4. **Baseline/statistical (profile-based)** — compare current aggregation against a learned profile (for example, outbound volume vs the host's normal), where supported *(verify current profile rule types in your version)*.
5. **CMDB-condition** — the filter includes CMDB facts: device type, criticality, business service, or "device not in CMDB" (a rogue-device detector that only a CMDB-first SIEM writes this naturally).

The three worked examples below are the section's shared use cases. Each gives the rule definition as a precise subpattern specification (FortiSIEM rules are GUI-built; where an XML export shape is shown it is **illustrative — verify current** against your version's rule export), a sample event, the expected incident, false positives, and tuning knobs. The full 10-rule pack is in [rules/fortisiem.md](../../rules/fortisiem.md).

### U1. Brute force followed by successful logon

**Detects:** ≥10 failed logons for one user from one source IP within 10 minutes, followed by a successful logon for the same user from the same source. **MITRE ATT&CK:** T1110.001 (Brute Force: Password Guessing). Same detection as Windows pack Rule 1 and SecOps pack Rule 1.

**Rule definition (subpattern spec):**

- **Subpattern A (failure burst):** filter `eventType IN (logon-failure group)` — in a Windows estate, `Win-Security-4625` *(verify current)*; group by `user`, `srcIpAddr`; aggregation `COUNT(matched events) >= 10`; window 10 minutes.
- **Subpattern B (success):** filter `eventType IN (logon-success group)` (`Win-Security-4624`); group by `user`, `srcIpAddr`; aggregation `COUNT >= 1`.
- **Relationship:** A `FOLLOWED_BY` B, correlated on the shared group-by keys (`user`, `srcIpAddr`), within the rule window (10 minutes). Incident attributes: copy `user`, `srcIpAddr`, `hostName` from the triggering events; severity High; category Security.

```xml
<!-- Illustrative rule-export shape only (verify current): the GUI subpattern
     spec above is the definition; do not paste this as-is. -->
<rule name="U1-BruteForce-Then-Success">
  <subpattern id="A" eventTypeGroup="LogonFailure"
              groupBy="user,srcIpAddr" aggregate="COUNT>=10" window="10m"/>
  <subpattern id="B" eventTypeGroup="LogonSuccess"
              groupBy="user,srcIpAddr" aggregate="COUNT>=1"/>
  <relationship type="FOLLOWED_BY" from="A" to="B" within="10m"/>
</rule>
```

**Why the group-by is the rule.** Counting failures globally would let ten unrelated users' typos sum into an incident. Grouping by `user + srcIpAddr` forces the burst and the success to be the same actor against the same account. Drop `srcIpAddr` from the group-by and you get the distributed variant (many sources, one account — password guessing from a botnet); keep both keys for the classic single-source shape and add the variant as a second rule with a higher threshold.

**Sample events (parsed):** ten `Win-Security-4625` events, `user=svc-backup`, `srcIpAddr=203.0.113.44`, `hostName=FS-01`, between 02:10:03 and 02:13:40; then one `Win-Security-4624`, same user/source, 02:14:02, logon type 3.

**Expected incident:** "Brute force followed by successful logon — svc-backup from 203.0.113.44", severity High, target FS-01, triggering events attached (the ten failures + the success).

**False positives:** stale saved credentials (a laptop retrying an old password, then succeeding after the user fixes it); service accounts with an expired password cycling; NAT/VPN egress aggregating several users behind one `srcIpAddr` (the user key limits this, but shared service accounts still collide).

**Tuning:** exclude known service accounts by exception, or raise their threshold; require the success's logon type to be network/remote (3/10) to skip console unlocks; lower severity when `srcIpAddr` is a known corporate egress and raise it for external sources; consider a second, lower threshold for privileged accounts (a CMDB/user-group condition).

**Validation:** Syntax-reviewed, not console-tested. Test with the rule-test facility against replayed 4625/4624 samples before activation.

### U2. Shadow-copy deletion (ransomware precursor)

**Detects:** a process-creation event whose command line deletes volume shadow copies. **MITRE ATT&CK:** T1490 (Inhibit System Recovery). Same detection as EDR pack Rule 1 and SecOps pack Rule 6.

**Rule definition (subpattern spec):**

- **Subpattern A (single-event match):** filter `eventType IN (process-creation group)` — Windows 4688 or Sysmon 1 as parsed in your estate *(verify current eventType strings)*; attribute condition: command-line attribute matches regex (case-insensitive) `(vssadmin(\.exe)?\s+delete\s+shadows|vssadmin(\.exe)?\s+resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+(catalog|backup)|bcdedit(\.exe)?.*recoveryenabled\s+no)`; group by `hostName`, `user`; aggregation `COUNT >= 1`; window 5 minutes (single-event rules still evaluate over a window).
- **Relationship:** single subpattern. Incident: severity Critical; copy `hostName`, `user`, process name and command line into the incident; attach a remediation action (§11) only after the allowlist below is proven.

**Sample event (parsed):** process creation on FS-01, `user=svc-backup`, parent `cmd.exe`, command line `vssadmin.exe delete shadows /all /quiet`, 02:19:11.

**Expected incident:** "Shadow copy deletion — FS-01", Critical, with the full command line in the incident detail.

**False positives:** backup software rotating snapshots (the legitimate `vssadmin` user in most estates); storage-admin maintenance scripts. Note the asymmetry: the same command from an interactive shell is exactly the attack, so allowlist by **signed parent process + service account + host role**, never by command string alone.

**Tuning:** exception for the backup agent's process path running as its service account on backup-role hosts (a CMDB device-group exception); severity stays Critical everywhere else. Pair with a host-isolation runbook — this rule's value is minutes, and a Critical incident nobody acts on for an hour is just documentation of the encryption.

**Validation:** Syntax-reviewed, not console-tested. Confirm your process-creation parser populates the command-line attribute (4688 needs command-line auditing enabled; Sysmon 1 carries it natively) — a rule on an empty attribute fails silently.

### U3. Outbound connection to a threat-intelligence IP

**Detects:** an internal host connecting to a destination IP on a threat-intelligence list (FortiGuard IOC service or a custom watch list, §7). **MITRE ATT&CK:** T1071 (Application Layer Protocol — C2 indicator contact). Same detection as Firewall pack Rule 4 and SecOps pack Rule 13.

**Rule definition (subpattern spec):**

- **Subpattern A:** filter `eventType IN (network-connection / firewall-allow group)` or traffic-flow events; attribute condition: `destIpAddr` **in watch list** `TI-Malware-IPs` (populated from FortiGuard IOC and/or custom feeds, §7); group by `hostName` (or source IP), `destIpAddr`; aggregation `COUNT >= 1`; window 5 minutes.
- **Relationship:** single subpattern. Incident: severity High (Critical if the host is CMDB-critical); copy host, destination IP, destination port, and the watch-list entry's source/confidence if your feed carries it.

**Sample event (parsed):** FortiGate allow log, `srcIpAddr=10.4.7.21` (FS-01), `destIpAddr=198.51.100.77`, port 443, 02:21:36; `198.51.100.77` is present in `TI-Malware-IPs` from the FortiGuard IOC feed.

**Expected incident:** "Connection to known-bad IP 198.51.100.77 — FS-01", with the flow/firewall events attached.

**False positives:** stale indicators (re-registered domains, reassigned cloud IPs), shared CDN/hosting addresses, and security-research traffic. TI matches are priority leads, not proof.

**Tuning:** filter the watch list by indicator confidence and age (expire entries — §7); exclude your own scanner/research egress by exception; add a second subpattern variant counting distinct internal hosts per bad IP (many hosts → likely feed error or a popular service; one host repeatedly → likely C2). Retrohunt: when a new indicator lands, search history for prior contact before assuming the incident is the first.

**Validation:** Syntax-reviewed, not console-tested. Verify the watch-list name and the destination-IP attribute your firewall parser populates (`destIpAddr` vs a vendor field) in Analytics before enabling.

> **Interview angle:** "How do you write a sequence detection in FortiSIEM?" — Two subpatterns: the first aggregates the precursor (filter + group-by + threshold + window), the second matches the outcome, joined with FOLLOWED_BY on shared group-by keys. The group-by keys are the correlation; the operator is just the ordering.

## 6. Correlation & alert/offense/incident management

FortiSIEM's alert container is the **incident**. A rule match creates (or updates) an incident with a title, severity, category (Security, Availability, Performance, Change, Other — `phIncidentCategory` *(verify current)*), a target (host/user/device), first/last-seen times, a count of triggering matches, and links to the triggering events. The **Incident Explorer** is the analyst's queue: filter by severity, category, organization, business service or rule; open an incident to see its events, CMDB context for the target, and related incidents on the same target.

**Grouping and deduplication.** Repeated matches of the same rule against the same target update the existing incident (count and last-seen advance) rather than spawning a new one each time, governed by the rule's incident settings and notification frequency. This is the behaviour you want for a brute-force burst — one incident with 400 triggering events, not 400 incidents — but check the grouping key: two different users attacked on one host should ideally be two incidents or one incident whose detail makes both users obvious. Tune per rule: identity rules group by user+source, host rules by host.

**Severity.** Incidents carry severity derived from the rule definition and can be influenced by CMDB criticality of the target — the same detection on a tier-1 server should outrank the same detection on a lab VM. Use this deliberately: set base severity by detection confidence, and let criticality escalate, rather than writing separate "critical server" copies of every rule.

**Lifecycle and auto-clear.** Incidents are Active until cleared — manually by an analyst (with a resolution such as True Positive / False Positive), by the system, or **automatically via the rule's clear conditions**: for example, "clear when the original rule has not triggered for 10 minutes", or "clear when a recovery event occurs" (the service is up again, the failure burst stops). Auto-clear is a gift for availability-style incidents and a hazard for security ones: a brute-force incident that auto-clears because the attacker paused for 11 minutes must still have been *seen*. Practical pattern: security rules auto-clear only on long silence (hours) or not at all; availability rules auto-clear on recovery. Whatever you choose, suppression of "cleared" notifications is a separate setting — otherwise auto-clear becomes an email flood (see below).

**Notification & automation policies.** Incidents drive notifications (email, SNMP, ticketing integrations, chat tools *(verify current channels)*) through notification/automation policies scoped by rule, severity, organization and time range. Policy design rules: page on severity+confidence, ticket on everything else; suppress clear-notifications for auto-cleared incidents; and make every notification carry the incident link and target so the on-call analyst lands in context, not in a search box. Case management (grouping incidents into cases with assignment and SLA-style tracking) is available *(verify current)* — use cases for multi-incident stories like §12, where four incidents are one intrusion.

**Tuning workflow.** The healthy loop is: review top incident-generating rules weekly → classify (true/false positive, with the resolution field, not in someone's head) → tune the *rule* (exception, threshold, group-by, CMDB condition) rather than mass-clearing incidents → re-test. Mass-clearing without rule changes teaches the system nothing and the queue refills tomorrow.

## 7. Threat intelligence

FortiSIEM's built-in TI is the **FortiGuard IOC service** *(verify current packaging)*: a subscription feed of malware IPs, domains, URLs and file hashes that FortiSIEM downloads on a schedule (incremental or full) and matches against events in real time via rules and retrospectively via reports/search. Out-of-the-box external sources have included feeds such as Emerging Threats, SANS, Zeus and Malware Domain lists, plus commercial platforms (ThreatStream, ThreatConnect, TruSTAR) *(verify current list)*.

**Custom feeds** plug into the same machinery: any source offering **CSV** or **STIX/TAXII** (1.x/2.0) can be ingested on a schedule, and feeds land in **watch lists** — named lists of IPs, domains, hashes or strings that rules test with an "in watch list" condition (U3) and that Analytics searches can filter on. Watch lists are also the home for your *local* lists: scanner IPs, break-glass accounts, sanctioned external services. Keep TI watch lists and allowlist watch lists as separate named objects with separate owners; merging them makes audits miserable.

**Matching patterns.** Three shapes cover most needs:

1. **Real-time rule match** (U3): connection/DNS/proxy event attribute in watch list → incident. Latency is seconds; this is the paging path.
2. **Retrospective match:** when a new indicator arrives, search stored events for historical contact. FortiSIEM's long online retention (storage is not licence-metered, §2) makes this cheap — run it as a scheduled report for high-confidence indicators.
3. **Enrichment match:** annotate events/incidents with TI context (feed source, confidence, first-seen) so triage starts informed. Where your version supports it, prefer this over binary matching for low-confidence feeds *(verify current)*.

**Expiry and confidence are the whole game.** Indicators rot: IPs get reassigned, domains lapse and re-register, hashes age out. Set per-feed expiry (30–90 days is a sane band for IPs/domains), honour confidence scores by tiering watch lists (high-confidence → paging rule; low-confidence → hunt/report only), and review the top-matching indicators monthly — a "malicious" IP matching thousands of events a day is usually a feed error or a CDN, and finding that out is tuning, not embarrassment. Record feed provenance on the watch list itself so an analyst can answer "says who?" from the incident.

> **Interview angle:** "A TI rule fires on a CDN address. What now?" — Treat it as a feed-quality incident: check indicator age/confidence, count distinct internal hosts (many hosts = likely shared infrastructure), expire or down-tier the entry, and keep the host investigation open until the *host's* behaviour is explained. Never just delete the indicator and close the ticket.

## 8. UEBA / analytics

FortiSIEM UEBA adds behaviour analytics over the agent telemetry and identity events the platform already collects. Its lineage is **ZoneFox**, the user-behaviour analytics company Fortinet acquired; the capability is **agent-based** (the Windows agent's process, file, network and logon telemetry is the rich input) and is **separately licensed** *(verify current)*. Machine-learning models build per-user and per-device baselines and raise anomaly incidents — unusual logon patterns, atypical process behaviour, risky data movement — and users/devices accumulate **risk scores** that rules and incident views can reference.

Use UEBA the way you would use any risk signal:

- **As a contributor, not a pager.** A single anomaly ("user logged on at an unusual hour") is weak; anomaly + rule incident on the same user/host is strong. Route UEBA anomalies into risk accumulation and weekly review of top-risk users/devices, and let high-fidelity rules (U1–U3) do the paging.
- **With a baseline period.** Models need weeks of normal behaviour per user/device; expect noise during onboarding, after reorganizations, and for accounts with genuinely erratic patterns (on-call engineers, shared workstations). Exclude service accounts from user-behaviour models or model them separately — a backup account's "behaviour" is a cron schedule.
- **With honest limits.** UEBA sees what agents and identity logs see. It does not see unmanaged devices, SaaS-only activity without an API feed, or encrypted payload content. Agent coverage gaps become UEBA blind spots, so report coverage (percentage of endpoints with healthy agents) alongside UEBA findings.

The profile/baseline rule types (§5) and UEBA overlap: use profile rules for simple, explainable baselines you control (host outbound volume), and UEBA for per-entity behaviour you cannot hand-write. When UEBA and a rule disagree, believe the rule's evidence and investigate the model's — that feedback loop is how the deployment improves.

## 9. Threat hunting

Hunting in FortiSIEM happens in **Analytics**: a GUI search over parsed events with filters on attributes and eventTypes, time ranges, group-by aggregations, and drill-down from chart to raw events. It is a filter-and-aggregate model rather than a free-text query language — you build a search by constraining attributes (`eventType`, `user`, `srcIpAddr`, `destIpAddr`, `hostName`, `phRecvTime` range), then group and count. Searches save as reports, and a good hunt graduates into a rule by rebuilding its logic as subpatterns (§5) — the filter you hunted with becomes the subpattern filter.

Three hunts that map to this guide's detections:

1. **"Who else did the attacker touch?"** Filter: `srcIpAddr = 203.0.113.44`, last 7 days, all eventTypes; group by `user`, `hostName`. You are scoping U1: every account and host that source touched, successes and failures. Then pivot: same `user`, all sources, 7 days — did svc-backup appear from anywhere else?
2. **"Ransomware precursors this week."** Filter: process-creation eventTypes; command-line attribute contains `vssadmin` OR `shadowcopy` OR `wbadmin delete`; group by `hostName`, `user`. This is U2 as a hunt — run it before enabling U2 as a rule to find your backup software's footprint and build the allowlist from evidence.
3. **"Rare external destinations."** Filter: traffic-flow/firewall-allow events, destination external; group by `destIpAddr` with distinct-host count = 1 and connection count ≥ 20 in 24h; sort by bytes out. Rare + repeated + one host is the beaconing shape; cross-check survivors against watch lists (U3) and CMDB business services (is this a sanctioned update server?).

Hunting discipline that transfers from every platform in this section: start from a hypothesis with a named ATT&CK technique, time-box the search, save the search with its rationale, and promote confirmed hunts to rules with the §5 lifecycle (test → shadow → tune → alert). FortiSIEM-specific tip: hunt on `phRecvTime` ranges you trust, and remember CMDB filters — "only tier-1 servers" is a filter dimension most SIEMs make you rebuild with lookup tables.

## 10. Dashboards & reporting

FortiSIEM dashboards combine security, availability and performance widgets, and the **business-service view** rolls device health up to the services the business recognizes ("Email", "Payments", "Factory line 3") — the view executives actually read. Build the five dashboards every SOC needs, in FortiSIEM terms:

1. **SOC operations:** active incidents by severity/category/organization, top rules by volume, mean time to clear, unassigned incidents older than SLA.
2. **Source health:** events per source category, silent sources (no events in N hours), Collector/agent health, EPS vs licence headroom.
3. **Identity risk:** top users by failed logons, U1-style incidents, UEBA top-risk users/devices.
4. **CMDB & coverage:** managed vs unmanaged devices, discovery freshness, devices by type/criticality, business services with stale members.
5. **Business service:** per-service incident and availability roll-up for stakeholder reporting.

**Compliance reporting** is a genuine FortiSIEM strength: pre-built report packs map collected data to frameworks such as **PCI DSS, HIPAA, ISO 27001, SOX and GDPR** *(verify current pack list)* — logon activity, privileged changes, audit-log integrity, and the other evidence auditors ask for. Reports schedule and export (PDF/CSV/email), and because storage is not licence-metered, keeping 12 months of searchable data for audit windows is a hardware decision, not a licensing negotiation. Two cautions: a compliance report is only as complete as your source coverage (the report will happily show zero violations for a system you never onboarded), and report definitions should be reviewed when frameworks or your estate change — schedule that review annually.

> **Interview angle:** "How do you prove log coverage to an auditor?" — Not with the compliance report alone: pair it with the source-health dashboard (every in-scope device sending, none silent), the CMDB managed-device list reconciled against the asset inventory, and retention evidence. Coverage is a chain: inventory → collection → parsing → retention → report.

## 11. SOAR / automation

FortiSIEM has two automation tiers. **Built-in remediation:** rules and incident policies can run **remediation scripts** against managed devices — block an IP on a FortiGate, disable an Active Directory user, shut a switch port, deauthenticate a WLAN client *(verify current script catalogue)* — and notification policies can create tickets and page humans (§6). **FortiSOAR** is Fortinet's separate full SOAR platform (playbooks, case management, broad integrations); FortiSIEM integrates with it two-way, escalating incidents into SOAR cases and receiving status back *(verify current)*. The Security Fabric ties FortiSIEM to FortiGate, FortiEDR and FortiNAC so detections and enforcement share context (a compromised-host signal can drive NAC quarantine, for example).

Design automation with the section's standing principle: **automate enrichment fully, automate containment conditionally, never automate irreversible actions without approval.**

- **Enrichment (always automate):** on incident creation, pull CMDB context, TI verdicts, recent user/host activity, and attach them. No human should spend the first ten minutes of an incident collecting facts the SIEM already has.
- **Conditional containment (automate with guardrails):** U3 (TI IP match) → block the destination IP on the FortiGate for 24h *and* open a ticket; U1 → force password reset + revoke sessions for the account, page the on-call. Guardrails: allowlist checks (never block your own egress, never disable break-glass accounts), time-boxed actions with automatic expiry, and a kill switch per playbook.
- **Approval-gated (human in the loop):** host isolation, disabling a privileged account, mass session revocation. The incident proposes; an analyst approves in one click; the action and approver are logged.

Worked shape — **U2 (shadow-copy deletion) response:** incident fires Critical → enrichment attaches host criticality, logged-on users, and the parent-process tree → policy isolates the host via EDR/Fabric action *after* analyst approval (or immediately, if your risk appetite and allowlist maturity justify it — ransomware minutes matter) → ticket to IR with the command line and triggering events → the incident stays open until IR closes it with a resolution; auto-clear is disabled for this rule. Every automated action writes back to the incident timeline, so the post-incident review can reconstruct who — human or script — did what.

## 12. Worked investigation walkthrough

**The "Night Shift" scenario** (shared across this section): at 02:10 an external source brute-forces the `svc-backup` account, succeeds, accesses LSASS on the target host, deletes shadow copies, and connects to a TI-listed IP. In FortiSIEM this story arrives as a cluster of incidents — here is how an analyst works it.

**02:14 — U1 fires.** Incident Explorer shows a new High incident: "Brute force followed by successful logon — svc-backup from 203.0.113.44", target FS-01. Opening it shows the triggering events: ten `Win-Security-4625` failures (02:10–02:13) and one `Win-Security-4624` success (02:14, logon type 3). The incident header already carries CMDB context: FS-01 is a Windows file server, criticality High, business service "File & Print", owner IT Operations. That context changes the temperature immediately — this is not a lab box, and `svc-backup` is a service account that should never log on interactively from the internet.

**First pivots (minutes 0–10).** From the incident, pivot on `srcIpAddr = 203.0.113.44` in Analytics: last 7 days, group by user and host. Result: only svc-backup, only FS-01 — a targeted guess, not a spray. Pivot on `user = svc-backup`: normal activity is a nightly backup job from the backup server (logon type 4/5, internal source); tonight's type-3 logon from an external IP is the first of its kind. Pivot on FS-01: what has this host done since 02:14?

**02:17 — LSASS incident.** The host pivot answers: a process-access event against `lsass.exe` by an unsigned binary in a temp folder (the LSASS rule from the pack). A second incident, Critical, target FS-01. The analyst groups both incidents into a case ("FS-01 possible compromise") and pages the on-call — credential dumping after a brute-forced service account is a confirmed-compromise pattern until proven otherwise.

**02:19 — U2 fires.** "Shadow copy deletion — FS-01", Critical, command line `vssadmin.exe delete shadows /all /quiet`, parent `cmd.exe`, user svc-backup. This is the ransomware precursor. The response policy proposes host isolation; the analyst approves. FortiEDR/Fabric isolates FS-01 from the network (management channel retained), and the FortiGate block for 203.0.113.44 is pushed. In parallel, the AD account `svc-backup` is disabled and its sessions revoked — the account is treated as compromised, and the backup job's failure tonight is an acceptable cost.

**02:21 — U3 fires (retroactively visible).** The TI rule incident "Connection to known-bad IP 198.51.100.77 — FS-01" is timestamped 02:21 — the outbound connection happened before isolation completed, or via the brief window before the block. Analytics scoping: search `destIpAddr = 198.51.100.77` across all hosts, 30 days. Only FS-01, only tonight. Search FS-01's outbound flows 02:14–02:22: the TI connection plus small DNS queries; no large transfer — exfiltration volume looks minimal, but the host is still rebuilt, not cleaned, because LSASS access means every credential that touched FS-01 is suspect.

**Containment & eradication.** FS-01 stays isolated; IR images it, rotates `svc-backup` and every credential cached on the host, and checks the domain controllers for svc-backup logons elsewhere (Analytics: user pivot across all hosts, 02:14 onward — none found; the attacker got one host and minutes, not the domain). The backup service is re-pointed to a new account with a long random password, logon restrictions (deny network logon except from the backup server), and the U1 rule gains a CMDB-aware variant: any interactive/network logon by a backup-service account from a non-backup host is Critical on first occurrence.

**Closure.** The U1 incident does not auto-clear (security rules here require manual closure); the analyst closes each incident with resolution True Positive, links them in the case, and records the timeline. The case closes when the rebuilt FS-01 returns with agents healthy and a week of clean telemetry. Lessons filed: service accounts need logon-type restrictions (prevention), the LSASS rule's allowlist worked (no AV noise during the incident), and the TI feed earned its keep — 198.51.100.77 was listed before tonight, which turned a "suspicious connection" into a named indicator in seconds.

## 13. Implementation roadmap

Eight weeks, same phase names as every guide in this section. A small estate can compress Phases 3–4 into Weeks 5–6; a multi-tenant MSSP build should not.

- **Phase 0, Week 0 — Decisions that are expensive to change.** Enterprise vs Service Provider deployment type; storage backend (ClickHouse shard/replica design for lifetime EPS); retention targets; organization/tenant structure; naming conventions for rules, watch lists, device groups; RBAC model (who can edit rules, parsers, credentials); NTP architecture. Exit criterion: a one-page design record signed by the SOC lead and infrastructure owner.
- **Phase 1, Weeks 1–2 — Foundations and priority ingestion.** Deploy Supervisor/Workers/Collectors; integrate identity (AD/Entra), domain controllers, firewalls/VPN, and EDR first — the sources behind U1–U3. Run discovery on server subnets; create discovery credentials per protocol with least privilege. Stand up source-health monitoring on day one. Exit criterion: DC + firewall + EDR events flowing, parsed, and visible in Analytics with correct `eventType`s.
- **Phase 2, Weeks 3–4 — Parsing validation and use-case mapping.** Validate parsers for every priority source (sample-event checks per eventType the rules need); write custom parsers for the top application logs using the test tool. CMDB hardening sprint: device-type overrides, criticality sign-off, business-service mapping, managed/unmanaged review against the device licence. Map the 10 pack rules to your eventTypes; enable them in test/shadow mode. Exit criterion: every pack rule's subpattern filters match real events in rule-test.
- **Phase 3, Weeks 5–6 — Detection hardening, TI and UEBA baseline.** Promote rules to alerting in severity order (U2, U1, U3 first); tune exceptions from shadow-mode evidence. Connect FortiGuard IOC + one custom feed; tier watch lists by confidence. Deploy agents to the UEBA pilot group; start the baseline clock. Exit criterion: paging rules live with measured false-positive rates; TI retrohunt run over full retention.
- **Phase 4, Weeks 7–8 — Response, automation and reporting.** Notification/automation policies per severity; remediation scripts for block-IP and disable-user with approval gates; FortiSOAR integration if licensed. Build the five dashboards (§10); schedule compliance reports; run a tabletop exercise on the §12 scenario. Exit criterion: an on-call analyst can work a U1 incident end-to-end from page to closure without tribal knowledge.

## 14. Tuning & pitfalls

The top eight, as symptom → cause → fix:

1. **Rules fire on the wrong severity (or not at all) for key servers.** → CMDB criticality/device-type is wrong or missing. → Fix discovery and overrides (§4); add a CMDB-completeness report to weekly ops. Never "fix" this by editing rule thresholds per host.
2. **Licence EPS exhausted by noise.** → Performance-monitoring jobs, debug logging or flow volume drown security events. → Measure EPS by source category; filter at source/Collector; sample flows; revisit monitoring-template verbosity.
3. **A rule silently never fires.** → The parser does not populate the attribute the filter tests (classic: command line on 4688 without auditing enabled), or the `eventType` string differs in your version. → Verify in Analytics: find one real event, inspect its attributes, then rule-test. Check parser content-update level.
4. **Incidents auto-clear before anyone sees them.** → Clear conditions tuned like availability rules. → Security rules: manual clear or long-silence clear; suppress clear-notifications separately so visibility is not confused with noise.
5. **Discovery finds everything and manages chaos.** → Broad discovery promoted wholesale to Managed; licence consumed by printers and test VMs. → Discover broadly, manage deliberately (§2): stage by subnet, review Unmanaged, promote by priority.
6. **Time-windowed rules smear or miss.** → Clock drift on devices/Collectors; analytics run on `phRecvTime`. → Enforce NTP everywhere; monitor Collector clock offset as a health metric; investigate any source whose `deviceTime` and `phRecvTime` diverge.
7. **TI rule pages on a CDN.** → Stale/shared indicator in a paging-tier watch list. → Confidence-tier the lists, expire indicators, count distinct hosts before paging (§7).
8. **Tenant data visible across organizations (MSSP).** → Collector-to-organization mapping or rule/report scoping error. → Test with a per-tenant analyst account after every structural change; treat `phCustId` filtering as a security control, not a display preference.

General tuning law, FortiSIEM-flavoured: when a rule misbehaves, suspect (in order) the CMDB, the parser, the group-by keys, and only then the threshold. Most "threshold problems" are identity problems wearing a number.

> **Interview angle:** "How would you onboard a new MSSP tenant?" — Create the organization, deploy/assign its Collector, run discovery with tenant-scoped credentials, apply the standard rule/report pack scoped to the org, validate with a tenant analyst login that no other org's data is visible, and baseline EPS against the tenant's licence before go-live.

## 15. Migration notes

Moving **to** FortiSIEM from the other three platforms in this section:

- **From Google SecOps (YARA-L/UDM):** your detections translate conceptually — YARA-L `match` variables become subpattern group-bys, `condition` counts become aggregations, multi-event joins become FOLLOWED_BY. What does not translate: UDM field paths (rebuild filters on FortiSIEM attributes/eventTypes), entity-graph TI joins (become watch-list conditions), and SecOps' long-retention retrohunt habit (FortiSIEM retention is your hardware's decision — plan it in Phase 0). Reference lists become watch lists; risk scores become incident severity + UEBA risk.
- **From IBM QRadar (CRE/AQL):** the mental model is closest — QRadar building blocks ≈ reusable subpattern filters; offense ≈ incident (but FortiSIEM grouping keys are per-rule, so re-decide each one); reference sets ≈ watch lists; AQL hunts become Analytics filter/group-by searches. DSM/QID knowledge converts to parser/eventType knowledge. Network hierarchy thinking converts to CMDB groups and business services — and then improves on it, because FortiSIEM's CMDB is discovered, not hand-drawn.
- **From Wazuh (XML rules/decoders):** decoders become XML parsers (the regex skills transfer directly); `frequency`/`if_matched_sid` correlations become subpattern aggregations and FOLLOWED_BY; CDB lists become watch lists; active-response scripts become remediation scripts. What changes most: Wazuh's agent-first, file-level depth (FIM/SCA) is matched by FortiSIEM agents/templates only where licensed — inventory your Wazuh use cases against agent licensing before promising parity. Alert-level tuning becomes severity + exception tuning.

What never translates, from anywhere: thresholds. Every number in this guide (10 failures, 10 minutes, 500 MB) is a starting point calibrated to a generic estate. Re-baseline each rule in shadow mode against your data (Phase 2–3) — a migrated rule with the old platform's thresholds is a new rule with untested assumptions.

## Summary

FortiSIEM's bet is that a SIEM should know what things *are*, not just what they *did*. The Supervisor/Worker/Collector architecture scales from all-in-one to MSSP; ClickHouse storage and content updates keep it current; XML parsers stamp `eventType` plus attributes (`phRecvTime`, `phCustId`, `phEventCategory` among them) that subpattern rules aggregate, sequence and negate into incidents; and the discovered CMDB — device type, criticality, business service — flows into filters, severity and triage. The same bet is its main risk: detections inherit CMDB and parser quality, and device+EPS licensing punishes unmanaged discovery. Build in the §13 order — foundations, parsing and CMDB truth, then detection, then automation — and the three worked detections (U1–U3) plus the 10-rule pack give you a paging-ready core within the first month.

## Things that change

Last verified: **2026-12** against FortiSIEM 7.6.x documentation. Re-verify before relying on: current minor version (7.6.1 at verification); storage-backend support posture (especially Elasticsearch); FortiSIEM Cloud packaging and FCU licensing; licensing models (device+EPS vs GB/day vs MSSP PAYG) and what agents/UEBA/IOC include; UEBA licensing and model features; built-in TI source list; compliance report pack list; remediation script catalogue; Supervisor HA variant behaviour; exact `eventType` strings and attribute names in your tenant (check Admin > Device Support > Event Types and the Event Data Model); rule XML export schema (snippets here are illustrative); minimum rule interval and profile-rule types.

## Further reading

Vendor documentation only (docs.fortinet.com):

- FortiSIEM product documentation hub — https://docs.fortinet.com/product/fortisiem/7.6
- FortiSIEM User Guide (rules, incidents, Analytics, parsers) — https://docs.fortinet.com/document/fortisiem/7.6.1/user-guide/187453
- Collect and Set Functions (parser function reference) — https://docs.Fortinet.com/document/fortisiem/7.6.0/user-guide/956470
- Base Event Data Model (`ph*` attributes) — https://docs.fortinet.com/document/fortisiem/7.6.0/fortisiem-event-data-model/649866
- Key Concepts (licensing, multi-tenancy) — https://docs.fortinet.com/document/fortisiem/7.6.0/user-guide/870556
- FortiSIEM Reference Architecture Using ClickHouse — https://docs.fortinet.com/document/fortisiem/7.2.0/fortisiem-reference-architecture-using-clickhouse/436964/enterprise
- External Systems Configuration Guide (per-device collection setup) — https://docs2.fortinet.com/document/fortisiem/7.1.6/external-systems-configuration-guide/742954/linux-server

Companion files in this repository: [FortiSIEM rule pack](../../rules/fortisiem.md) · [Windows rules](../../rules/windows.md) · [Firewall & Network rules](../../rules/firewall-network.md)
