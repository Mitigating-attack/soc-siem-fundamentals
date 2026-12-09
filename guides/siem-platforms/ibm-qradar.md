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

## 5. Detection language

Two halves analysts confuse: **CRE rules** decide suspicion in real time and create offenses; **AQL** searches stored Ariel data. A saved AQL search is not a rule. Mature shops keep both — rules detect, AQL investigates and prototypes.

### CRE anatomy

The **Custom Rules Engine (CRE)** evaluates **event**, **flow**, **common** (both), and **offense** rules. A rule = **tests** + **responses**. Test families in constant use:

- **Field/category tests** — QID/category in group, log source type, username, custom-property regex, network-hierarchy membership, port/protocol.
- **Threshold tests** — at least N events with same *X* in M minutes (stateful counting by a chosen field).
- **Sequence tests** — A followed by B within a window, optionally sharing fields (same source IP/username).
- **Reference-data tests** — field is in a reference set/map (§7).
- **Stateful/absence-style tests** — distinct-value counting, missing-expected-event patterns (verify current test names in your Rule Wizard).

**Building blocks** are reusable test groups with no response — QRadar's macros. IBM ships families like `BB:CategoryDefinition:*`, `BB:HostDefinition:*`, `BB:FalsePositive:*` (names vary by content pack — verify in your console). Your own (`BB:Auth: Failed Logon`) become the vocabulary every rule speaks: fix a definition once, not in forty rules. Treat blocks as versioned detection content with owners and change notes — QRadar's strongest detection-engineering feature.

**Responses**: create/contribute to an **offense** (with chosen **indexing field**, §6), dispatch an event, update reference data, notify, custom action, escalate to SOAR. Disabling all responses except "dispatch event" is shadow mode — logic runs, results searchable, nobody paged. Use it for every new rule's first week.

### U1 — Brute force followed by successful logon (T1110.001)

**Building block `BB:Auth: N Failed Logons (10 in 10m)`** (event type, no offense response):

- Test 1: category in the authentication-failure family (shipped category block, or 4625/IdP-failure QIDs — prefer categories).
- Test 2 (threshold): ≥ **10** events, same **source IP** and same **username**, in **10 minutes**.

**Rule `Auth: Brute Force Then Success`** (event rule):

- Test 1 (sequence): block matches, followed by an authentication-success event (success category/4624-class) with same source IP and username within **10 minutes** ("when these rules match in order" style test — verify wording in your version).
- Test 2 (guard): source not in `BB:FalsePositive: Known Auth Noise Sources`.
- Response: offense **indexed on source IP**, severity high; add username+source to `Watchlist: Compromised Candidates` (short TTL).

Index on source IP because the attacker infrastructure is the pivot: one IP brute-forcing three accounts should be one offense, not three (§6).

**Sample input:** twelve 4625-class events, `svc-backup` from `203.0.113.9` in 4 minutes, then one 4624-class success, same pair. **Expected offense:** one offense on `203.0.113.9` containing the success plus contributing failures, magnitude elevated by the sequence.

**AQL hunting version** (calibrate thresholds retrospectively; AQL has no JOIN across event sets — hence the sequence test in the rule):

```sql
SELECT username, sourceip, COUNT(*) AS failures
FROM events
WHERE CATEGORYNAME(category) ILIKE '%auth%fail%'
GROUP BY username, sourceip
HAVING failures >= 10
ORDER BY failures DESC
LAST 24 HOURS
```

**False positives:** stale saved credentials retrying then succeeding; service accounts with rotated passwords; NAT/VPN egress aggregating users (grouping on username+source mitigates). **Tuning:** threshold 10→15, window 10m→30m for slow guessing, privileged-account variant at 5, exclude service-account patterns in the *block* — never by disabling the rule.

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

### U2 — Shadow-copy deletion via command line (T1490)

Single-event detection: process creation whose command line matches ransomware pre-encryption tooling. In QRadar, first *extract* the command line — many Windows DSMs don't normalize it.

**Step 1 — custom property `ProcessCommandLine`** (DSM Editor, Windows/Sysmon source type; payload layout varies — verify against your payloads; skip if your DSM already populates one):

```text
Property:   ProcessCommandLine
Extraction: regex
Regex:      CommandLine:\s*(.+?)(?:\r?\n|$)
Optimized:  Yes (production rule test depends on it)
```

Test against real payloads (quoted paths with spaces) before deploying; optimized properties apply only to events after deployment.

**Step 2 — building block `BB:Process: Shadow Copy Deletion`:**

- Test 1: Windows Security/Sysmon source, process-creation QID/category (Sysmon 1 / 4688 class).
- Test 2: `ProcessCommandLine` matches (case-insensitive): `(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*/set.*recoveryenabled\s+no|Win32_ShadowCopy.*Delete)` — one shared definition for rule, pack, and hunts.
- Test 3 (guard): username not in `BB:FalsePositive: Backup Admins` and host not a backup server.

**Step 3 — rule `Ransomware: Shadow Copy Deletion`:** test = block matches; response = offense **indexed on destination IP** (the host at risk; groups follow-on encryption behaviour), severity critical; add host to `Watchlist: Ransomware Suspects` (TTL 7d); notify; SOAR escalation (§11).

**Sample input:** Sysmon 1, `svc-backup` on `SRV-BACKUP01`, `vssadmin.exe Delete Shadows /all /quiet`. **Expected offense:** one critical offense on the host IP, ready to chain with LSASS/U3 offenses (§12).

**False positives:** backup/maintenance scripts, storage admins pre-patching, some installers. Tune via the guard block; consider a sequence variant requiring mass file modification within 30 minutes.

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

### U3 — Outbound connection to a known-bad IP (T1071 / TA0011)

**Step 1 — reference set `TI: Malicious IPs`:** IP set with per-feed **TTL** (e.g. 30d curated C2, shorter for noisy feeds), populated by TI app/STIX-TAXII, TIP API, or rule responses — never hand-maintained (§7).

**Step 2 — rule `TI: Connection to Known-Bad IP`** (common rule):

- Test 1: destination IP in `TI: Malicious IPs`.
- Test 2: destination not local (network hierarchy) — inbound scans are a separate, lower-severity case.
- Test 3 (guard): source not in `BB:FalsePositive: TI Research Hosts`.
- Response: offense **indexed on source IP** (the internal host to contain), severity high; add source to `Watchlist: TI Contact` (TTL 24h) so U1/U2 magnitude rises on repeat appearance.

**AQL equivalent** (retro-check when a feed lands):

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS flows
FROM flows
WHERE REFERENCESETCONTAINS('TI: Malicious IPs', destinationip)
  AND flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
ORDER BY flows DESC
LAST 7 DAYS
```

**Sample input:** flow `10.0.5.23 → 203.0.113.66:443`, destination in set (added 3d ago, TTL 30d). **Expected offense:** one offense on `10.0.5.23`; repeat flows contribute, not re-page.

**False positives:** shared-hosting/CDN IPs on lists, sinkholes, stale entries (TTL is the fix), research traffic. Tier feeds: high-confidence → offense; low-confidence → watchlist-only contribution.

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

> **Interview angle:** "Building block vs rule?" — A block is reusable tests with no response; a rule adds responses. Blocks are vocabulary, rules are sentences. Fix a definition in one block and every referencing rule improves.

## 6. Correlation & alert/offense/incident management

### Offense indexing is the design decision

A rule response creating an offense **indexes** it on one field (source IP, destination IP, username, log source, custom property — options vary by rule type; verify in your Rule Wizard). Later firings with the same index value *contribute* instead of creating new offenses. Index on **source IP** for attacker-infrastructure stories (U1, spraying), **destination/host** for asset-at-risk (U2), **username** for account compromise across hosts, **custom property** (asset ID) when CMDB identity beats IPs. Wrong indexing is QRadar's most common design error — ask per rule: *"If this fires 50 times in an hour, what single thing should one offense be about?"*

### Magnitude = relevance + severity + credibility

- **Severity** — how bad the event/rule is (rule-assigned, category-influenced).
- **Credibility** — source trustworthiness (per-log-source settings; a tuned EDR outranks raw syslog).
- **Relevance** — target importance (asset weight, hierarchy context; a DC outranks a test VM).

Magnitude (0–10) orders triage and can drive responses (escalate ≥ 8). It's an ordering, not a probability. Set credibility honestly — everything at maximum destroys the signal.

### Lifecycle, chaining, tuning

Offenses move open → assigned/follow-up → closed with a **closing reason** (false positive, benign true positive, confirmed incident…; lists configurable). **Chaining** links related offenses (same host/user) so multi-rule incidents read as one story (§12). Closing reasons are data: "false positive by rule" weekly = your tuning backlog.

Tuning a noisy offense, in order ("disable the rule" is not on the list): 1) read its events — which block test matches benign traffic? 2) fix the definition in the building block; 3) add a named, owned `BB:FalsePositive:*` guard (scanners, backup accounts); 4) check hierarchy/asset data — half of "rule noise" is context data; 5) check indexing (fragmentation masquerades as noise); 6) shadow-mode the change a week, measure; 7) annotate the rule with note + date.

> **Interview angle:** "Tune a noisy offense without disabling the rule?" — Fix the matching test in the building block or add a false-positive guard, verify hierarchy/indexing, shadow-mode, and measure false-positive closures before/after. Disabling loses the true positives the rule exists for.

## 7. Threat intelligence

Three consumption paths, increasing maturity: 1) **reference sets via API/manual** (the U3 pattern — right default for curated lists); 2) **Threat Intelligence app with STIX/TAXII feeds** mapping indicators into reference data with expiry (verify current app/TAXII support); 3) **IBM X-Force feeds** — historically integrated, but X-Force Threat Intelligence was divested in 2024 with a 31 Aug 2026 end-of-life date (verify current status/replacement before building on it).

**Reference data** is the substrate for TI and much else:

| Type | Shape | Use |
|---|---|---|
| Set | list of values | TI matching, allowlists, watchlists |
| Map | key → value | IP→owner, user→department |
| Map of sets | key → set | user→known IPs |
| Table | key → columns | user→dept+manager+location (`REFERENCETABLE` in AQL) |

Entries carry **TTL** — indicators expire unless refreshed, keeping TI honest. Populated by feeds, API, rule responses (U1's watchlist), imports; consumed by rule tests and AQL (`REFERENCESETCONTAINS`, `REFERENCEMAP`, `REFERENCETABLE`). Every set needs an owner, TTL rationale, and named consumer; delete orphans quarterly. Match destinations for egress C2, sources for inbound attempts (aggregate, lower severity), hash/domain/URL properties where DSMs expose them — always with hierarchy and research-host guards.

## 8. UEBA / analytics

Separate two stories. **QRadar Advisor with Watson** (Watson-assisted investigation) was divested and carries a **31 August 2026 end-of-life date** — say it plainly: do not build new workflows on it; if you run it, plan replacement (verify current). The **UBA app** risk-scores users from auth/network/activity signals with an ML add-on (verify current status/models/licensing). Honest limits: identity reconciliation is prerequisite (personal + admin + `svc-*` accounts fragment risk), scores need a baseline period, and analyst feedback keeps them calibrated. UBA risk contributes to triage order, never pages alone.

**QRadar Network Insights (QNI)** DPI appliances emit enriched flows (application ID, file hashes, TLS/DNS metadata — verify current features; the 1940 G2 has published withdrawal dates, verify current). Worth it when your blind spot is egress/east-west content; not a substitute for log coverage. QNI fields become flow properties for rules/AQL. **App Exchange** rounds out analytics: **Use Case Manager** (ATT&CK mapping/gaps, verify current), **Pulse** dashboards, **Log Source Management** — run on an App Host, update like content.

## 9. Threat hunting

### AQL anatomy

```sql
SELECT <fields/functions>
FROM events | flows
WHERE <filters>
GROUP BY <fields> HAVING <aggregate conditions>
ORDER BY <field> DESC LIMIT <n>
LAST <n> HOURS | DAYS
```

Workhorse functions (verify signatures in your console's AQL reference): `QIDNAME(qid)`, `CATEGORYNAME(category)`, `LOGSOURCENAME(logsourceid)`, `LOGSOURCETYPENAME(devicetype)`, `REFERENCESETCONTAINS('Set', field)`, `REFERENCEMAP`, `REFERENCETABLE`, `UNIQUECOUNT(field)`, `INCIDR('10.0.0.0/8', sourceip)`, `DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')`, `RULENAME(creeventlist)`, plus `COUNT/SUM/AVG` with `GROUP BY`/`HAVING`.

**Events vs flows:** events = what systems reported; flows = what talked to what, how much. A hunt needing both is two queries sharing a pivot — AQL doesn't join the tables. **Performance:** bound time first; filter on indexed fields (category, source type, IPs) before payload regex; prefer optimized properties; aggregate instead of returning raw millions. Save good hunts as saved searches; promote proven hunts to rules (WHERE→block tests, HAVING→threshold, shadow-mode first).

### Six hunts to start with

```sql
-- H1 Failed logons per user+source (U1 calibration) — see §5
-- H2 Password spraying: one source, many distinct users
SELECT sourceip, UNIQUECOUNT(username) AS users, COUNT(*) AS failures
FROM events
WHERE CATEGORYNAME(category) ILIKE '%auth%fail%'
GROUP BY sourceip HAVING users >= 10
ORDER BY users DESC LAST 24 HOURS

-- H3 Everything a suspicious IP touched (scoping pivot)
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, QIDNAME(qid) AS ev,
       LOGSOURCENAME(logsourceid) AS src, destinationip, username
FROM events WHERE sourceip = '203.0.113.9'
ORDER BY starttime DESC LAST 7 DAYS

-- H4 Rare outbound ports (flows)
SELECT sourceip, destinationip, destinationport, COUNT(*) AS conns
FROM flows
WHERE flowdirection = 'L2R' AND destinationport NOT IN (80,443,53)
GROUP BY sourceip, destinationip, destinationport
ORDER BY conns DESC LIMIT 50 LAST 24 HOURS

-- H5 Beaconing: same pair, many distinct hours
SELECT sourceip, destinationip,
       UNIQUECOUNT(DATEFORMAT(starttime,'HH')) AS hrs, COUNT(*) AS flows
FROM flows WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip HAVING hrs >= 12
ORDER BY hrs DESC LAST 24 HOURS

-- H6 Large outbound transfers (exfiltration scoping)
SELECT sourceip, destinationip, SUM(sourcebytes) AS bytes_out
FROM flows WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip HAVING bytes_out > 100000000
ORDER BY bytes_out DESC LIMIT 20 LAST 24 HOURS
```

Plus **H7** TI retro-check (U3's AQL at `LAST 30 DAYS` whenever a feed lands) and **H8** shadow-copy command lines (`ProcessCommandLine` ILIKE '%vssadmin%') — retro-hunting new detections over retained data reveals their true FP rate before they page anyone.

## 10. Dashboards & reporting

Console dashboards, the **Pulse** app, and scheduled **Reports** over saved searches. Build five, in order: 1) **offense triage** (open by magnitude/age/assignee — the shift home screen); 2) **source health** (volume vs baseline, last-event staleness, unknown rate, EPS headroom); 3) **identity risk** (logon patterns, U1-class firings, UBA top users); 4) **network egress** (top destinations, H4/H6, TI contacts); 5) **detection health** (offenses and FP-closure rate by rule, shadow volumes, Use Case Manager coverage — verify current). Compliance reports (PCI/HIPAA/ISO/SOC 2) are a QRadar strength, but a report is only as honest as its saved search — review the AQL annually; DSM/category changes silently alter `CATEGORYNAME` filters. Reports need owners and change notes, like rules.

## 11. SOAR / automation

**IBM QRadar SOAR** (Resilient heritage) is a **separate on-premises product**: cases, playbooks, functions/integrations, breach-notification module. SaaS SOAR editions were divested and reached end of life 14 April 2026; **on-premises SOAR stayed with IBM** (verify current lifecycle). Confusing the two is the most common QRadar planning error since 2024.

**Cases** are SOAR's container; SIEM offenses escalate into cases with artifacts pre-populated (verify current connector mechanics). **Playbooks** (newer visual designer — verify current naming) succeed **legacy rules + workflows** from the Resilient era; build new automation as playbooks (verify current guidance). **Functions/integrations** act on EDR/IdP/firewall/ticketing/comms: enrichment automates fully, containment (isolate host, disable user, block IP) sits behind approval gates. Flow: rule response → offense → magnitude-based escalation → case → playbook enriches → analyst approves containment → closure reason feeds SIEM tuning (§6).

Sketch (U2): magnitude ≥ 8 escalates; playbook pulls host owner/criticality, checks `Watchlist: TI Contact`, attaches recent AQL results, presents one approval — *isolate host* — with a 15-minute SLA. Automate enrichment, gate isolation, never auto-close a ransomware-precursor case.

## 12. Worked investigation walkthrough — "Night Shift"

**Scenario (shared across all four guides).** 02:10 — brute force against `svc-backup`; success from a foreign IP; LSASS access; `vssadmin delete shadows`; outbound to a TI-listed IP. U1, LSASS, U2, U3 fire in order.

**02:14 — U1 offense.** Indexed on `203.0.113.9`, magnitude 8 (sequence severity, credible WinCollect/IdP sources, privileged account on the backup server). Events show 14 failures (02:10–02:13) then success at 02:13, destination `SRV-BACKUP01`; the hierarchy correctly labels the source remote, not VPN pool (§4).

**Pivots.** `username = svc-backup` over 7 days (normally authenticates only from the backup server — tonight is the sole anomaly); H3 on the source IP:

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, QIDNAME(qid) AS ev, destinationip
FROM events WHERE username = 'svc-backup'
ORDER BY starttime DESC LAST 7 DAYS
```

Containment 1: disable/reset `svc-backup` via SOAR approval (§11) — a guessed service-account password is compromised until rotated everywhere.

**02:16 — LSASS offense chains in.** Indexed on host `SRV-BACKUP01` (Sysmon 10-class, lsass target — rule pack Rule 6); chaining links it to U1 (shared host/user), magnitude rises. Scope process creations since 02:00:

```sql
SELECT DATEFORMAT(starttime,'HH:mm:ss') AS t, username, ProcessCommandLine
FROM events
WHERE destinationip = '10.0.5.23' AND CATEGORYNAME(category) ILIKE '%process%'
ORDER BY starttime ASC LAST 2 HOURS
```

**02:17 — U2 fires.** `vssadmin.exe Delete Shadows /all /quiet` → critical host offense; host added to `Watchlist: Ransomware Suspects`; SOAR presents isolation approval. Containment 2: isolate `SRV-BACKUP01`; add `203.0.113.9` to `Blocklist: Perimeter` (TTL 30d) so perimeter enforcement and future contact offenses trigger from reference data (§7).

**02:19 — U3 confirms egress.** Flow to `203.0.113.66:443` matches `TI: Malicious IPs`. H6 shows 2.3 MB out pre-isolation — staging volume, not bulk exfiltration. Extend: H5 beaconing (30d), H7 estate-wide TI retro-check. No other host contacted the IP: blast radius one host, one account.

**Closure.** Offenses closed *confirmed incident — contained*, linked to the SOAR case; `svc-backup` rotated, over-privileged interactive logon removed; privileged-account U1 variant threshold lowered to 5; H8 scheduled weekly; tuning note on U1. Four offenses, one chained incident — the offense model earning its keep.

## 13. Implementation roadmap

Standard phases (small estates may compress Phases 3–4 into Weeks 5–6):

- **Phase 0, Week 0 — expensive-to-change decisions.** Confirm on-premises track/version/support (verify current); domains/tenancy, retention per data class, naming (`Domain: Rule`, `BB:Domain: Name`, `Purpose: Set`), RBAC, EPS/FPM sizing on peaks (§2), hierarchy draft from IPAM.
- **Phase 1, Weeks 1–2 — foundations, priority ingestion.** Console+EC/EP (+App Host), HA, NTP everywhere. Tier-1 sources in LSM: DCs/IdP, EDR, firewalls, VPN, email/DNS. Validate parsing (unknown rate ≈ 0); source-health dashboard before any rule goes live.
- **Phase 2, Weeks 3–4 — parsing validation, use-case mapping.** Custom properties (command lines, URLs, hashes; optimized where rules need them). Map pack use cases to DSMs/categories; build core blocks (`BB:Auth:*`, `BB:Process:*`, `BB:FalsePositive:*`); shadow-mode U1–U3 + top five.
- **Phase 3, Weeks 5–6 — hardening, TI, UEBA baseline.** Promote shadow rules with reviewed indexing (§6); TI feeds → reference sets with TTLs (§7); UBA baseline if licensed (§8); Use Case Manager ATT&CK gap review (verify current).
- **Phase 4, Weeks 7–8 — response, automation, reporting.** Closing-reason discipline; SOAR escalation with approval-gated containment (§11); five dashboards (§10); compliance reports with reviewed AQL; tabletop Night Shift (§12). Cadence thereafter: weekly FP review, monthly block/reference-data audit, quarterly hierarchy/DSM check.

## 14. Tuning & pitfalls

1. **400 offenses for one spray** → indexing on username for an infrastructure rule → re-index on source IP (§6).
2. **Brute-force rule never fires** → coalescing/count semantics, or category test misses IdP QIDs → validate blocks against real payloads; check coalesced-count handling (§2).
3. **AQL hunts time out** → non-optimized regex over 30 days, unbounded → bound time, filter indexed fields first, optimize hot properties (§4, §9).
4. **"External attacker" = your VPN** → stale hierarchy → IPAM-tied change process, quarterly reconciliation (§4).
5. **TI rule fires on a CDN for a month** → no-TTL entry from noisy feed → TTL tiers, offense vs watchlist-only feeds (§7).
6. **Events dropped mid-incident** → sustained EPS over license → peak analysis, source filtering, headroom alerting (§2).
7. **SIM Generic quietly growing** → vendor format/DSM change blinded category rules → unknown-rate dashboard, DSM change control (§10).
8. **One rule edit broke three others** → copy-pasted logic, no blocks → block-first authoring, shadow-mode edits (§5).

## 15. Migration notes

Moving *to* QRadar on-premises: **from Google SecOps** — UDM types map lossily to QID categories (principal/target roles flatten; entity thinking becomes reference sets + indexing); YARA-L logic ports to threshold/sequence tests but syntax doesn't; SOAR playbooks rebuild; long hot retention becomes Data Node/EPS discipline. **From FortiSIEM** — `eventType`→QID/category and subpattern sequences→sequence tests map well; CMDB context (criticality, business service) has no direct equivalent — approximate with asset profiles, hierarchy, reference tables; incident auto-clear becomes manual closing-reason discipline. **From Wazuh** — decoders→DSMs/properties, frequency rules→threshold tests, CDB lists→reference sets (clean port, TTLs an upgrade); agent-native FIM/SCA has no native equivalent — keep Wazuh feeding QRadar or replace with EDR. **From divested QRadar SaaS** — choose XSIAM migration vs on-premises QRadar vs another SIEM; DSM/QID content, AQL, and reference data port in principle, suite-only features don't (verify current tooling/entitlements with both vendors). In all directions export detection *ideas*, reference data with TTLs, and tuning history — syntax is cheap to rewrite; knowing why threshold 10 is not.

> **Interview angle:** "You inherit 2,000 open offenses — first week?" — Triage by magnitude/age, close stale noise with honest reasons (creating tuning data), fix top noisy rules at block level, verify hierarchy/source health, re-index fragmenters. Never mass-close without reasons — you'd delete the tuning evidence.

## Summary

QRadar on-premises remains a serious enterprise SIEM: DSM/QID normalization, building-block engineering, offenses with magnitude, AQL over events and flows, and TTL'd reference data form a coherent system — exercised here by sequence correlation (U1), custom-property process detection (U2), and TI matching (U3). Its costs are concrete: EPS/FPM discipline, wizard rules resisting detection-as-code, property performance traps, and a product line whose SaaS half was sold in 2024 and ended in 2026 while on-premises continues under IBM (verify current). Master offense indexing, the building-block habit, and the network hierarchy and you understand QRadar; the rest is vocabulary. Practise with [rules/ibm-qradar.md](../../rules/ibm-qradar.md).

### Things that change (accuracy register)

- Ownership: QRadar SaaS sold to Palo Alto Networks (closed 4 Sep 2024); SaaS end-of-life 14 Apr / 31 Aug 2026; IBM retains on-premises SIEM + SOAR (verify current roadmap/support).
- Versions: guide targets 7.5.x; 7.6.0 GA in 2026 reported (verify current).
- Advisor with Watson: divested, end of life 31 Aug 2026 — do not build on it (verify current).
- UBA, QNI, Use Case Manager, X-Force feed, Community Edition, licensing model, SOAR playbook guidance: (verify current).
- Category/block names, rule-test wording, AQL signatures vary by version/pack — verify in your console.

### Further reading (IBM documentation)

- IBM QRadar documentation set: https://www.ibm.com/docs/en/qradar-common — Administration Guide (components, HA, licensing), DSM Guide (parsing, QID map), CRE rules/building blocks, AQL reference.
- IBM QRadar SOAR documentation: https://www.ibm.com/docs/en/qradar-soar — cases, playbooks, on-premises lifecycle.
- IBM Support lifecycle pages for QRadar SIEM/SOAR (verify current versions and retirements before planning).
- Palo Alto Networks end-of-life policy, QRadar SaaS section — authoritative dates for the divested line.
