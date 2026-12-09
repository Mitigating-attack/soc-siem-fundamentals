# Google SecOps Implementation

> Part 9 of the SOC & SIEM Fundamentals series — learning the job from zero. This guide moves from vendor-neutral concepts to one concrete platform: Google SecOps. Everything here builds on the earlier guides (parsing, normalization, integration, detection rules), so read those first if any term feels new.

Google SecOps is Google's security operations platform. It combines a cloud-native SIEM (Security Information and Event Management — the system that collects, normalizes, and correlates logs) with SOAR (Security Orchestration, Automation and Response — case management and automated playbooks) in one console. Its SIEM core was originally called Chronicle, and you will still hear that name in older documentation and community posts. If you have used Microsoft Sentinel, Splunk Enterprise Security, or IBM QRadar, the job is the same — collect security telemetry, detect attacks, investigate them — but the architecture, data model, and detection language are different enough that a direct lift-and-shift from another SIEM rarely works. This guide explains how the platform is put together, how data gets in, how detection works, and how to roll it out without the usual first-month mistakes.

> **A note on figures.** Retention periods, ingestion limits, and pricing in cloud SIEMs change frequently. Where this guide mentions numbers of that kind, treat them as orientation and **verify current** values against Google's documentation and your contract before designing around them.

## What Google SecOps is

### The two halves: SIEM and SOAR

Google SecOps has two functional halves that share one interface:

- **The SIEM half** ingests logs from across your estate, normalizes them into a common data model, runs detection rules over them in near real time, and keeps a long searchable history so you can hunt backwards when a new threat appears.
- **The SOAR half** turns detections into cases: it groups related alerts, enriches them, runs playbooks (automated sequences of enrichment and response steps), and tracks analyst work through to closure.

The important design choice is that these are not two products bolted together with an API. A detection in the SIEM can automatically open a case in the SOAR, the case shows the same underlying events, and response actions taken in the case (isolate a host, disable a user) write back into the same timeline. For a small SOC, that single-pane flow removes a lot of copy-pasting between tools.

### Architecture in one paragraph

Data flows through four stages. **Ingestion:** logs arrive via forwarders, APIs, or direct connectors and are stored raw. **Normalization:** parsers convert each raw log into the Unified Data Model (UDM), a single schema with fields like `principal.hostname`, `target.ip`, and `metadata.event_type`, so a Windows logon and an Okta logon look structurally identical. **Detection:** rules written in YARA-L 2.0 run over the normalized stream, alongside Google-curated detections and threat-intelligence matching. **Investigation and response:** analysts pivot through entity timelines, graphs, and cases, and playbooks automate the repetitive parts. Underneath all of this sits Google-scale storage and search, which is the platform's main architectural bet: instead of buying indexer hardware and rationing what you ingest, you send data to Google's cloud and search a year or more of history at interactive speed (retention: verify current terms).

That bet shapes everything else in this guide. A traditional on-premises SIEM forces you to choose what *not* to collect because storage and licensing punish volume. A cloud SIEM like SecOps pushes the constraint elsewhere: network egress to send the data, parser quality, and your team's ability to write detections against the data model. Teams that migrate expecting "the same SIEM, but hosted" usually struggle; teams that migrate expecting "a data platform with detections on top" usually do well.

### Where SecOps fits among SIEMs

SecOps competes with Microsoft Sentinel, Splunk, Elastic Security, and others. Its distinctive strengths are long, fast-searchable retention, the UDM normalization model, native integration with Google threat intelligence (Mandiant) and VirusTotal, and YARA-L as a purpose-built detection language. Its trade-offs are equally real: it is cloud-only (data leaves your network), its detection language is proprietary (rules do not port in or out without translation), and the parser ecosystem, while large, is thinner than Splunk's for obscure on-premises appliances. None of that makes it better or worse in the abstract — it makes the implementation choices in this guide matter.

## Integration mechanisms: getting data in

A SIEM with no data detects nothing, so integration is where implementations succeed or fail. SecOps offers several ingestion paths. Most real deployments use three or four of them at once.

### Forwarders (Bindplane-based)

For on-premises sources — Windows servers, Linux hosts, network appliances that emit syslog — you deploy a forwarder: a small agent or collector that receives or reads logs locally and ships them to SecOps over HTTPS. Google's current forwarder is built on Bindplane, an open-source telemetry pipeline (based on OpenTelemetry collector technology). In practice this means:

- **Windows:** the forwarder collects Windows Event Log channels (Security, System, Sysmon, PowerShell) and forwards them. You choose channels and event IDs at the collector so you do not pay to ship noise.
- **Linux and network devices:** the forwarder receives syslog (UDP/TCP, ideally TLS) from firewalls, switches, and Linux hosts, or tails files on the host.
- **Pipeline management:** Bindplane gives you a managed way to configure, version, and monitor these pipelines centrally — processors can filter, redact, and reshape events *before* they leave your network, which matters for cost and for data-protection rules.

Operationally, treat forwarders like any production agent: deploy them with your configuration management (Ansible, SCCM, Group Policy), monitor their health centrally, and alert when a forwarder stops sending. A silent forwarder is a blind spot, and blind spots are where attackers live.

### Ingestion API

For anything that can make an HTTPS call — custom applications, home-grown tooling, SaaS products with webhooks — SecOps exposes an ingestion API. You authenticate, POST structured or unstructured events with a log type, and the platform stores and parses them. The API is also how many third-party tools integrate: a vendor's product sends its events directly rather than through your forwarder. Use the API when the source is software you control or a SaaS product with a native SecOps integration; use forwarders when the source is infrastructure you operate.

### Direct connectors and feeds

For major platforms, Google maintains direct integrations that pull data on a schedule using the source's API — no forwarder needed. The categories you will meet most often:

| Category | Typical sources | Why it matters |
|---|---|---|
| **EDR / endpoint** | CrowdStrike, SentinelOne, Microsoft Defender, Carbon Black | Process, file, and network telemetry — the richest single source for detection |
| **Identity** | Microsoft Entra ID, Okta, Google Workspace, Active Directory (via forwarder) | Logons, MFA events, privilege changes — identity is the most-attacked surface |
| **Cloud audit** | AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs | Control-plane actions: who changed what in your cloud accounts |
| **Email** | Microsoft 365 / Exchange, Google Workspace Gmail logs, email gateways | Phishing delivery, mailbox rules, message trace |
| **Network** | Firewalls, proxies, DNS resolvers, NetFlow/IPFIX collectors | Who talked to whom; DNS and proxy logs catch command-and-control |
| **SaaS & collaboration** | Salesforce, Slack, Box, GitHub audit logs | Data access and sharing events outside your perimeter |
| **Vulnerability & asset** | Tenable, Qualys, asset inventories | Context: is the vulnerable asset actually exposed? |

Two habits make connectors work well. First, grant the connector a dedicated, least-privilege service account whose only job is reading logs, and rotate its credentials on a schedule. Second, confirm *which* events the connector actually pulls — some pull alerts only, not the underlying raw telemetry, and detections written against raw events will silently never fire.

### Labels, namespaces, and organization

Ingested data carries metadata that tells the platform where it came from: a **log type** (which parser to apply), and optionally **ingestion labels** and a **namespace**. Labels are key–value tags you attach at ingestion (for example `environment: production`, `region: eu-west`, `business_unit: retail`). Namespaces partition data, which matters most for managed service providers (MSSPs) and large enterprises that run several logical tenants in one instance. Decide your labeling scheme on day one, before the first forwarder ships: retroactively labeling a year of history is painful, and labels are how you later scope rules ("only alert on production identity logs"), build per-team dashboards, and prove data-residency boundaries to auditors.

### Data quality monitoring

Ingestion is not "done" when the first event arrives. A production SecOps deployment monitors:

- **Volume per source:** events per minute per log type, with alerts on sudden drops (broken agent) and spikes (misconfiguration or an attack generating noise).
- **Parser success rate:** the share of events that normalized cleanly versus fell into an unparsed bucket. A vendor firmware update can change a log format overnight and quietly break a parser.
- **Latency:** time from event occurrence to searchable. API-polled sources lag by design; forwarder sources should be near real time. Know each source's expected lag before you write "within 5 minutes" detections against it.
- **Field completeness:** are the fields your rules depend on (`principal.user.userid`, `target.ip`) actually populated for this source, or empty?

Build a small "pipeline health" dashboard in week one and review it daily during rollout. Every mature SOC learns the same lesson: the most dangerous detection failure is not a bad rule, it is a dead feed nobody noticed.

## UDM: the Unified Data Model

### Why a common model matters

In a raw-log SIEM, every vendor invents its own field names: one firewall writes `src_ip`, another writes `sourceAddress`, an EDR writes `LocalAddress`. A detection for "this host connected to a known-bad IP" must then be written once per vendor, and kept in sync forever. Normalization solves this by mapping every source into one schema. In SecOps that schema is the **Unified Data Model (UDM)**, and it is the single most important concept in the platform. Every detection, search, dashboard, and UEBA analytic operates on UDM fields — never on raw vendor fields.

UDM describes an event from the perspective of a security analyst. The fields you will use daily include:

- `metadata.event_type` — what kind of event this is (`USER_LOGIN`, `PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `FILE_CREATION`, and so on). This is the backbone field: most rules start by selecting an event type.
- `metadata.vendor_name` / `metadata.product_name` — which product produced the event.
- `principal.*` — the actor: the user, host, process, or IP that initiated the action (`principal.user.userid`, `principal.hostname`, `principal.process.command_line`, `principal.ip`).
- `target.*` — the object acted on (`target.hostname`, `target.user.userid`, `target.file.full_path`, `target.ip`, `target.url`).
- `security_result.*` — the verdict attached to the event: action taken (`ALLOW`, `BLOCK`, `QUARANTINE`), category, severity, and rule names from the source product.
- `network.*` — protocol details: DNS questions and answers, HTTP method and status, bytes sent and received.
- `about.*` — additional entities the event mentions (a file hash, a domain) that are neither principal nor target.

The principal/target framing is worth internalizing because it makes cross-vendor rules natural: "a principal user logged into a target host and failed 10 times" reads the same whether the source is Windows, Linux, or Okta.

### Parsers: raw log in, UDM out

Normalization is done by **parsers**. Google ships parsers for hundreds of common log types; each parser reads the raw format and emits UDM. SecOps parsers are written in a configuration language (historically called CBN — Configuration Based Normalization) and consist of extraction logic (regular expressions, JSON paths, key–value splits) plus mapping statements that assign extracted values to UDM fields. Three principles govern good parser work, and they are the same ones from our parsing guide:

1. **Parsing before normalization.** First cut the raw log into fields faithfully; only then map fields into the model. A parser that regex-grabs a value straight into a UDM field without an intermediate field stage is brittle and hard to debug.
2. **Preserve the raw event.** SecOps keeps the original log alongside the normalized version. When a parser is wrong — and eventually one will be — the raw event is your evidence and your re-parse source.
3. **Map semantics, not just names.** `principal.ip` must be the actor's IP, not merely "an IP that appeared in the log." Mis-mapped fields produce detections that fire on the wrong entity, which is worse than no detection.

When Google's parser for your source does not exist or misses fields you need, you write or extend a **custom parser**. The workflow is: collect representative raw samples (including edge cases — empty fields, IPv6, localized timestamps), build the extraction, map to UDM, test against samples in the parser editor, and validate field population rates after deployment. Budget real time for this. In most implementations, parser work for the top 10 sources is a few days; the long tail of obscure appliances is where weeks disappear. Prioritize ruthlessly: a perfect parser for a source that feeds no detection is wasted effort.

### Enrichment on top of UDM

After normalization, SecOps enriches events with context: asset and identity data (which user owns this host, is this a server or a workstation), GeoIP for external addresses, and threat-intelligence matches. Enrichment is what turns "IP 203.0.113.7" into "an external IP in a country we never operate in, flagged by two intelligence feeds." Keep your asset and identity feeds current — stale ownership data makes every downstream analytic (especially UEBA) confidently wrong.

## Detection with YARA-L 2.0

### The language

Detections in SecOps are written in **YARA-L 2.0**, a declarative language designed for security events (it descends from YARA, the malware-pattern-matching language, but targets log events rather than files). A rule has up to five sections:

```yara
rule example_brute_force_then_success {
  meta:
    author = "SOC Team"
    description = "Many failed logons followed by a success for one user"
    severity = "High"
    mitre_attack_technique = "T1110.001"

  events:
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $fail.target.user.userid = $user
    $ok.target.user.userid = $user
    $ok.metadata.event_timestamp.seconds > $fail.metadata.event_timestamp.seconds

  match:
    $user over 10m

  outcome:
    $failed_count = count($fail.metadata.id)
    $risk_score = 80

  condition:
    $fail and $ok and $failed_count >= 10
}
```

- **meta** — documentation: author, description, severity, MITRE ATT&CK mapping. Treat it as mandatory; future you is a different person.
- **events** — the pattern: conditions on UDM fields, using placeholder variables (`$fail`, `$ok`) for events and shared variables (`$user`) to join events together.
- **match** — the grouping key and time window: "group by user over 10 minutes." Omit it for single-event rules.
- **outcome** — computed values: counts, distinct counts, max/min, and the `risk_score` that feeds entity risk (see UEBA below).
- **condition** — the final logic that decides whether the rule fires.

Because rules operate on UDM, one rule covers every vendor that produces that event type. The brute-force rule above fires on Windows, Okta, and Entra ID logons alike, provided their parsers populate `USER_LOGIN` and the result action correctly. That leverage is the payoff for the normalization investment.

### Three rule shapes

- **Single-event rules** match one event against field conditions (a process named `vssadmin.exe` with `delete shadows` in the command line). Fast, precise, and the right shape for high-confidence atomic behaviours.
- **Multi-event (correlation) rules** join two or more event placeholders over a window with a match key and thresholds (10 failures then a success; one IP touching 50 hosts). These catch attack *sequences* and are where most high-value detections live.
- **Risk-based rules** do not alert directly; they add risk score to an entity (user, host, IP) when suspicious-but-not-conclusive behaviour occurs. When accumulated risk crosses a threshold, an alert fires with the full contributing history attached. Risk-based alerting is how you catch slow, low-and-slow intrusions without paging an analyst for every odd event.

### Curated detections and rule tuning

Google ships **curated detections**: vendor-maintained rule packs covering common techniques, updated as threats evolve. Use them as your baseline on day one — they give immediate coverage while you learn the platform — then layer custom rules for your environment's specifics. Treat curated rules like any other rule: review their logic, check which of your sources they actually match, and tune.

Tuning follows the same lifecycle as in any SIEM, with SecOps-specific levers:

1. **Run new rules in alerting-off (test) mode** and review what they *would* have fired on, using historical data (retrohunt, below, makes this easy).
2. **Measure precision:** of the alerts produced, how many were real? A rule below roughly 20–30% precision needs work before it pages anyone.
3. **Tune with structure, not suppression:** exclude by signer, parent process, asset role, or business justification — never by "ignore this host forever" without an expiry and an owner.
4. **Set severity and risk scores deliberately.** Severity drives triage order; risk score drives UEBA accumulation. Inflating either destroys trust in both.
5. **Version and review rules like code.** Keep rules in source control where possible, require peer review for production changes, and re-test after parser changes — a parser update can silently change what a rule matches.

## Threat intelligence: Mandiant and VirusTotal

Threat intelligence (TI) is curated knowledge about adversary infrastructure and tooling — malicious IPs, domains, file hashes, and the campaigns behind them. SecOps integrates two Google-owned intelligence sources natively:

- **Mandiant threat intelligence** provides analyst-curated indicators and context: which threat groups use an indicator, what campaign it belongs to, and how confident the assessment is. In SecOps this appears as enrichment on matching events and as **Applied Threat Intelligence** — pre-built detections that match your telemetry against Mandiant's indicator set, so a connection to a known command-and-control domain alerts with campaign context attached, not just "bad IP."
- **VirusTotal** enrichment answers "has anyone seen this file hash / domain / URL, and what did they conclude?" When an event contains a hash, SecOps can attach VirusTotal verdicts (detection counts, file metadata, related infrastructure), turning a bare hash into an investigable lead.

The operationally important property is **retroactive matching**: because SecOps retains long history, a newly published indicator can be matched against *past* events. When a vendor discloses that domain `evil.example` was malicious in March, you can ask "did anyone here resolve it in March?" and get an answer in minutes. In a SIEM with 30 days of hot data, that question is unanswerable. This is also where TI discipline matters: indicators age, domains get re-registered, and shared infrastructure (CDNs, cloud IPs) makes naive IP blocking dangerous. Use TI matches as high-priority *leads* with context, tune by confidence and indicator type, and expire stale indicators rather than alerting on them forever.

## UEBA: user and entity behaviour analytics

**UEBA** (User and Entity Behaviour Analytics) detects behaviour that is anomalous *for that entity*, rather than matching a known-bad pattern. SecOps builds behavioural baselines for users, hosts, and other entities from your normalized data — typical logon hours, usual peer group (people with similar roles), normal data-access volumes, first-seen relationships (this user has never touched that server before) — and scores deviations as **entity risk**.

Three ideas make UEBA work in practice:

- **Peer-group comparison.** "Alice downloaded 5 GB" means little alone. "Alice downloaded 5 GB, 40× her peer group's median, at 03:00, from a system she has never accessed" is a finding. Peer groups keep the baseline honest for roles whose normal *is* unusual (backup admins, developers).
- **Risk accumulation.** Individual anomalies add risk to the entity; alerts fire when cumulative risk crosses a threshold, with every contributing event listed. This is the same risk machinery YARA-L outcome `risk_score` feeds, so custom rules and UEBA analytics compound into one entity risk picture.
- **A baseline period.** UEBA needs history before its scores mean anything — plan for several weeks of data collection (verify current guidance) before treating risk alerts as pageable. During the baseline, review the highest-risk entities weekly with the team; that review both calibrates thresholds and teaches analysts what the scores represent.

UEBA's failure mode is garbage context: if your identity feed says Alice is in Finance when she moved to IT six months ago, her peer group is wrong and every score is noise. UEBA quality is bounded by asset and identity data quality — another reason the enrichment feeds from the UDM section deserve maintenance.

## Retrohunt: searching the past with new knowledge

**Retrohunt** runs a detection rule (or an indicator search) over historical data instead of the live stream. It answers the question every SOC eventually faces: "We just learned about technique X / indicator Y — were we hit before we knew to look?" Typical triggers:

- A new CVE is disclosed and you need to know if exploitation was attempted last month.
- A threat-intelligence feed publishes indicators from a campaign that has been running for weeks.
- You write a new detection and want to know what it *would* have caught over the past quarter before enabling it live.

Retrohunt is also the safest way to test new rules: run the rule backwards over 30–90 days, inspect the matches, tune until precision is acceptable, then promote it to live alerting. Two practical notes. First, retrohunts over long windows are compute-heavy; scope them (specific event types, specific entities) rather than scanning everything. Second, a retrohunt hit is a lead about the past, not proof of current compromise — investigate whether the activity is ongoing before declaring an incident, and check whether the indicator was malicious *at the time* of the event, not just today.

## Investigation and response

Detection is half the job; the other half is answering "what happened, how bad is it, and what do we do now?" SecOps investigation tooling is organized around **entities**:

- **Entity pages and timelines:** search a user, host, IP, domain, or file hash and get a chronological timeline of every related event across all sources — logons, process launches, DNS lookups, file changes — because UDM made them one dataset. Timelines are where intrusions become stories instead of alert piles.
- **Graph views:** visualize relationships (this host contacted these IPs; this user logged into these servers) to see lateral movement and scope at a glance.
- **Asset and identity context:** each entity carries enrichment — owner, criticality, vulnerability posture — so triage starts with "how much does this asset matter?" already answered.
- **Cases (SOAR):** detections become cases with grouped alerts, evidence, analyst notes, and SLA timers. Playbooks automate the repeatable steps: enrich indicators, check asset criticality, open a ticket, and — with human approval gates where appropriate — execute response actions such as isolating a host in the EDR or disabling a user in the identity provider.

Design your playbooks with the same care as detections. Automate enrichment aggressively (it is safe and saves the most analyst time), automate containment cautiously (a wrong auto-isolation of a production server is its own incident), and always keep a human-approval step for irreversible actions until the playbook has a track record.

## Dashboards and reporting

SecOps provides native dashboards built on UDM searches, plus integration with Looker for heavier business-intelligence reporting. Build dashboards in three layers:

1. **Operations dashboards (for the SOC floor):** alert volume by severity, open cases by age, MTTD (mean time to detect) and MTTR (mean time to respond), top noisy rules, pipeline health (source volumes, parser failures). If a number on this dashboard moves, someone should know why within the hour.
2. **Coverage dashboards (for detection engineering):** which MITRE ATT&CK techniques have live detections, which log sources feed them, rule precision over time, and sources with data but no detections (your coverage gaps, made visible).
3. **Executive reporting (monthly, via Looker if needed):** incident counts and outcomes, coverage trend, risk-entity trend, and the business translation — what was prevented or contained, in language a non-technical reader can act on.

The metrics discipline matters more than the tooling: pick few metrics, define them once (what exactly counts as "detected" for MTTD?), and do not let every team invent its own. A dashboard nobody trusts is worse than none, because it still consumes the meeting.

## Retention, scale, and tenancy

SecOps stores normalized data in Google's cloud with long default retention (historically around a year of searchable data; verify current terms) and searches it without the hot/warm/cold tier juggling of on-premises SIEMs. Practically, this changes behaviour: analysts hunt over quarters, not days, and retrohunt becomes routine. The costs move to ingestion volume and egress from your network to Google, so the forwarder-side filtering from the integration section is your main cost lever: drop debug noise at the collector, keep security-relevant events.

For **multi-tenancy** (MSSPs, or enterprises with strict business-unit separation), namespaces and role-based access control partition data and permissions: analysts see their tenant's data, rules can be scoped per tenant, and reporting rolls up where permitted. Design tenancy before onboarding sources — moving data between namespaces after the fact is not a casual operation. Also confirm data-residency requirements early: where logs are stored and processed is a compliance question your legal team will ask, and "the cloud" is not an answer.

## Implementation roadmap

A phased rollout beats a big-bang cutover. The sequence below assumes a mid-size estate and a small SOC; compress or stretch the weeks to fit, but keep the order — each phase depends on the previous one.

### Phase 1 (Weeks 1–2): foundations and priority ingestion

- Stand up the tenant: regions, namespaces, labels scheme, admin roles, SSO for analysts.
- Connect the five priority sources: identity (Entra ID/Okta/AD), EDR, firewall/proxy/DNS, email, and cloud audit logs. These cover the majority of initial detections.
- Deploy forwarders for Windows/Linux estates; validate volumes and parser success per source.
- Build the pipeline-health dashboard; start the daily data-quality review.
- Enable curated detections in test mode; review what they match.

### Phase 2 (Weeks 3–4): parsers and use-case mapping

- Close parser gaps for priority sources; write custom parsers where fields your rules need are missing.
- Map your existing use cases to YARA-L. Start from a known-good library — for example, this repository's 137 explained rules — and translate the highest-value 20 first (brute-force-then-success, LSASS access, shadow-copy deletion, impossible travel, mailbox forwarding). Our companion pack, [Google SecOps YARA-L rules](../rules/google-secops.md), shows the translation pattern.
- Retrohunt each translated rule over available history; tune precision before live alerting.
- Wire asset and identity enrichment feeds; verify ownership data with IT.

### Phase 3 (Weeks 5–6): detection hardening and UEBA baseline

- Promote tuned rules to live alerting in severity order; set risk scores deliberately.
- Begin the UEBA baseline period; weekly review of top-risk entities with the team.
- Turn on Applied Threat Intelligence and VirusTotal enrichment; define TI triage handling.
- Build SOC operations and coverage dashboards; agree metric definitions.

### Phase 4 (Weeks 7–8): response and reporting

- Convert top alert types into SOAR cases with enrichment playbooks; add human-gated containment for the two or three actions you rehearse most (host isolation, account disable).
- Run a tabletop exercise using a retrohunt finding as the scenario.
- Publish the first monthly executive report; review coverage gaps and queue the next source onboarding wave (remaining SaaS, OT/IoT, application logs).

### Common pitfalls

- **Ingesting everything, detecting nothing.** Volume is not coverage. Every source onboarded should light up named detections, or it is expensive storage.
- **Skipping parser validation.** Rules written against fields that are empty for a source fail silently. Check field population before blaming the rule.
- **Alerting on day one.** New rules need a test-mode period with retrohunt evidence. A SOC flooded in week one learns to ignore the console by week three.
- **Neglecting identity/asset feeds.** UEBA, risk scoring, and triage context all degrade quietly when these rot.
- **Treating TI as truth.** Indicators are leads with expiry dates, not verdicts.
- **No owner for the pipeline.** Assign a named owner for forwarder health, parser changes, and rule lifecycle. Unowned systems decay.

## Migrating from a legacy SIEM

Most SecOps adoptions replace an existing SIEM (Splunk, QRadar, Sentinel, ArcSight). Migration is a translation exercise, not a copy:

- **Rules do not port mechanically.** SPL, AQL, and KQL express logic differently from YARA-L, and the underlying data models differ more than the syntax. Translate by *intent*: what behaviour, which entities, what threshold, what exclusions — then re-express against UDM. Our rule packs are written platform-neutrally for exactly this reason.
- **Expect parser gaps.** Your legacy SIEM may have a decade of custom parsing for odd appliances. Inventory sources by detection value, re-parse the top tier properly, and accept that the long tail takes time.
- **The cost model flips.** On-premises licensing often punishes ingestion volume; cloud models shift cost to ingestion plus egress. Re-run your volume math with forwarder-side filtering included, and verify current pricing before committing.
- **Run in parallel briefly.** Dual-run critical detections for a few weeks, compare alert sets, and investigate every divergence — each one teaches you something about a parser, a field, or a rule assumption.
- **Retrain the team on UDM and YARA-L.** Analysts fluent in SPL need deliberate practice with the principal/target model and match/outcome thinking. Budget training time; it pays back in rule quality within a quarter.

## Summary

Google SecOps is a cloud SIEM+SOAR built on three bets: normalize everything into UDM, detect with YARA-L over that model, and keep enough history to hunt backwards. Implementation success follows the same order as the architecture: get priority data in cleanly (forwarders, APIs, connectors — with labels and health monitoring), invest in parsers so UDM fields are trustworthy, translate your best use cases into tuned YARA-L with retrohunt evidence, layer Mandiant/VirusTotal intelligence and UEBA risk on top, and close the loop with cases, playbooks, and honest metrics. Do those in sequence and the platform's scale works for you; skip the data-quality steps and no detection language will save you.

**Next:** work through the [Google SecOps YARA-L rule pack](../rules/google-secops.md) — fourteen of this repository's highest-value detections expressed as production-shaped YARA-L, each with its UDM fields and false positives explained.
