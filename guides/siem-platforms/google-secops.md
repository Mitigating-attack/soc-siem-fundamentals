# Google SecOps — Implementation Guide

> Part 9 of the SOC & SIEM Fundamentals series, in the [SIEM Platforms](README.md) section. Google SecOps is Google's cloud-native SIEM+SOAR. This guide follows the section's shared template so you can compare it side by side with [IBM QRadar](ibm-qradar.md), [FortiSIEM](fortisiem.md) and [Wazuh](wazuh.md). Companion material: the [YARA-L rule pack](../../rules/google-secops.md) (14 detections), the [Google SecOps SOAR deep-dive](google-secops-soar.md), and [Common concepts](00-common-concepts.md).
>
> **Last verified: 2026-12.** Google renames, repackages and re-prices this platform often. Anything tagged **(verify current)** is a product detail (a name, limit, default, field path or function) to check against Google's documentation or your contract before building on it. The full list is in [Things that change](#things-that-change) at the end.

**At a glance**

| | |
|---|---|
| Deployment | Cloud-native SaaS only (Google Cloud); forwarders/collectors on-prem |
| Data model | UDM (Unified Data Model) — strict, entity-centric (principal/target) |
| Detection language | YARA-L 2.0 (declarative, multi-event correlation) |

**Where it shines:** long, fast-searchable retention that makes retrohunting routine; one normalized model (UDM) so a single rule covers every vendor producing that event type; native Google Threat Intelligence (Mandiant + VirusTotal) with retroactive indicator matching; SIEM and SOAR in one console sharing the same entity model.

**Where it hurts:** cloud-only — data leaves your network, which some regulators and data-residency rules constrain; YARA-L and UDM are proprietary, so rules don't port in or out without translation; parser coverage for obscure on-prem appliances is thinner than Splunk's; feature entitlements vary by package, so "SecOps has X" always needs "…in our tier?" attached.

## 1. Architecture & deployment models

Google SecOps has two functional halves in one interface. The **SIEM half** ingests logs, normalizes them into UDM, runs YARA-L detections and curated analytics, and keeps a long searchable history. The **SOAR half** (from the 2022 Siemplify acquisition; the name still appears in older material) turns detections into cases, groups and enriches alerts, and runs playbooks. They are not two products bolted together: a detection opens a case showing the same underlying events, and response actions write back into the same timeline. The SIEM core was originally called **Chronicle**; APIs, IAM roles (`roles/chronicle.*`) and older docs still use that name.

```mermaid
flowchart LR
    subgraph Sources
        EP[Endpoints & servers]
        NET[Firewalls, proxy, DNS]
        IDP[IdP: Entra / Okta / AD]
        CL[Cloud audit: AWS / Azure / GCP]
        EM[Email & SaaS]
    end
    EP --> FWD[Forwarders / gateways<br/>Bindplane-based]
    NET --> FWD
    IDP --> FEED[Feeds & connectors]
    CL --> FEED
    EM --> FEED
    FWD --> ING[Ingestion<br/>raw storage]
    FEED --> ING
    ING --> PARSE[Parsers CBN<br/>raw → UDM]
    PARSE --> DET[YARA-L rules +<br/>curated detections + ATI]
    DET --> CASE[Cases & playbooks<br/>SOAR]
    PARSE --> HUNT[UDM search & retrohunt]
    DET --> RISK[Entity risk / UEBA]
```

Data flows through four stages. **Ingestion:** logs arrive via forwarders, feeds, APIs or native Google Cloud export and are stored raw. **Normalization:** parsers convert each raw log into UDM, so a Windows logon and an Okta logon look structurally identical. **Detection:** YARA-L rules, Google-curated detections and threat-intelligence matching run over the normalized stream. **Investigation and response:** entity timelines, graphs, cases and playbooks.

**Deployment model.** There is no on-prem SecOps. Your tenant lives in a Google Cloud region (choose for data residency at provisioning; moving later is painful). What you *do* deploy is the collection tier: agents and gateway collectors inside your network (§3). Tenancy is handled with **namespaces** (asset partitioning), **ingestion labels** and **data RBAC scopes** — design these before the first source connects (§3.5). Availability and scaling of the platform itself are Google's problem; availability of your collectors is yours.

> **Interview angle:** "What is Google SecOps, in one sentence?" — Google's cloud SIEM+SOAR: it normalizes all telemetry into one data model (UDM), detects with YARA-L over that model, and keeps enough history to hunt backwards when new threat knowledge appears.

## 2. Licensing & cost model

SecOps is sold in packages (historically Standard / Enterprise / Enterprise Plus) with feature entitlements — Applied Threat Intelligence, BigQuery export, UEBA depth, retention — varying by tier **(verify current tier names, contents and metering model; never quote prices from memory)**. Metering has historically related to ingestion volume and/or other units depending on contract; confirm how *your* contract meters before modelling cost.

What drives cost in practice:

- **Ingestion volume.** Firewall, DNS and cloud data-plane logs dominate. Edge filtering (§3.4) is the main lever.
- **Egress.** Data must travel from your network to Google; large estates should model network egress, not just licence units.
- **Retention.** Long retention is the platform's headline; extended retention beyond the default (historically ~12 months searchable, verify current per package) is a contract line.
- **Entitlement surprises.** Promising ATI, UEBA or BigQuery export to stakeholders before confirming the tier includes them.

Cost traps: ingesting debug-level syslog "because the cloud can take it"; cloud data-plane logs (S3 object-level, GCS data access) enabled org-wide without a detection need; duplicate copies from redundant appliances; and sampling sources that rules *count* (sampling breaks thresholds — trim fields instead, §3.4).

## 3. Integration mechanisms

Most data arrives by one of four paths; real deployments use all four.

| Path | Best for | Who runs it | Main failure mode |
|---|---|---|---|
| Forwarder / collector (Bindplane-based) | On-prem servers, syslog appliances, files | You | Silent agent death; full buffers in outages |
| Feeds (pull/push, console-managed) | SaaS APIs, cloud buckets, event streams | Google (you configure) | Expired credentials; API permission changes |
| Ingestion API | Custom apps, middleware | You | Batch/quota errors; wrong log-type label |
| Native Google Cloud ingestion | GCP audit logs, SCC findings, Workspace | Google | Org export scope set too narrowly |

### 3.1 Forwarder architecture

Google's recommended collector is the **Bindplane agent** (an OpenTelemetry Collector distribution), centrally managed by **Bindplane Server**; Google ships an edition for SecOps customers (naming/licensing verify current). The older standalone Chronicle forwarder still runs in many estates — treat it as legacy for new builds (verify current support status).

Design points that matter:

- **Two tiers: edge agents and gateways.** Endpoints run a lightweight agent reading local sources (Windows Event Log channels, files, journald) and send to a **gateway** tier. Syslog-only appliances send to gateways directly. Only gateways need outbound internet to Google — one firewall rule set, one place for filtering/routing.
- **High availability.** Gateways in pairs behind a load balancer (L4 VIP for TCP syslog, or DNS round-robin). Avoid UDP syslog through a load balancer — no delivery feedback, unpredictable spreading. Prefer TCP+TLS; UDP only for devices with nothing else, to a gateway on the same segment.
- **Buffering.** Configure persistent (file-backed) sending queues so an outage fills disk instead of dropping events. Size: *peak EPS × avg event size × outage seconds × 1.5*. Example: 5,000 EPS × 800 B × 4 h ≈ 58 GB → provision ~90 GB. Alert at 50% queue use, not 100%.
- **Agent health is a detection dependency.** Bindplane reports agent status and throughput centrally. Feed "agent disconnected" and "throughput dropped >80% vs same hour last week" into the SOC queue as P2 operational alerts. A dead collector is a blind spot.
- **Windows specifics.** Collect `Security`, `System`, `Microsoft-Windows-Sysmon/Operational`, `Microsoft-Windows-PowerShell/Operational`, `Microsoft-Windows-Windows Defender/Operational` at minimum; filter by event ID at the agent with an allowlist your rules use.

### 3.2 Ingestion API: batch vs streaming

The API accepts **unstructured** logs (raw lines + log type; SecOps parses) and, for some integrations, **pre-normalized UDM events**. The surface has been moving from the original Chronicle ingestion API to Google Cloud–style REST methods (verify current method names, size limits ~1 MB/request historically, and quotas). Practical rules: batch by log type, stay under limits with margin, retry 429/5xx with exponential backoff + jitter, dedupe on your side if the source can replay.

"Streaming" usually means **push feeds** — Pub/Sub, HTTPS webhooks, Amazon Data Firehose, Azure Event Hubs — rather than a socket API. Send **raw** rather than pre-normalized UDM in almost all cases: Google maintains the parser, you keep the raw log for re-parsing, and you avoid owning a mapping layer. Authenticate with a dedicated service account per integration, least privilege, secrets in a secrets manager (workload identity federation where supported, verify current).

### 3.3 Feed catalogue by source category

Google maintains hundreds of log types with default parsers; confirm the exact feed type and parser per product in the console (verify current). The usual shapes:

| Category | Representative sources | Typical path | Confirm before relying on it |
|---|---|---|---|
| EDR | CrowdStrike, Defender for Endpoint, SentinelOne, Carbon Black | Streaming API, bucket export (e.g. Falcon Data Replicator via S3), Event Hub | Raw **telemetry** or alerts only? Process rules need telemetry incl. command line + hashes |
| Identity | Entra ID (sign-in + audit), Okta, Workspace, AD via forwarder | API feed; DCs via forwarder | Failures included (spraying needs them); MFA fields; non-interactive sign-ins |
| Cloud audit | CloudTrail, Azure Activity, GCP Audit Logs | S3/SQS, Event Hub/Storage, native GCP | All regions/accounts (org trail); data-plane events are separate and costly |
| Email | M365 audit/Defender for Office, Gmail logs, Proofpoint/Mimecast | Management Activity API, Workspace feed, vendor API | Message trace ≠ mailbox audit; inbox-rule creation lives in mailbox audit |
| Proxy/SWG | Zscaler, Netskope, Squid, PAN URL logs | Vendor cloud feed or syslog→gateway | URL, user, user agent, bytes, category populated |
| DNS | Windows DNS, Infoblox, BIND, Umbrella, Cloud DNS | Forwarder or vendor API | Query **and** client IP present |
| Firewall | Palo Alto, Fortinet, Check Point, ASA/FTD | Syslog→gateway (TCP/TLS) | Allowed *and* denied on key zones; NAT fields mapped (pre/post-NAT) |

Two habits: dedicated least-privilege service account per connector, rotated on schedule; and verify *which* events a connector pulls — alerts-only connectors silently disable every raw-event rule you write.

### 3.4 Edge pipeline design (Bindplane): shape, filter, route

The cheapest event is the one you never ship. Three stage types:

1. **Shape (light parsing).** Extract only routing fields (severity, event ID, category). Leave full normalization to SecOps parsers — two parsers fighting over one log is a debugging nightmare.
2. **Filter.** Drop documented noise: debug syslog, health checks, Windows events with no detection/investigation use, duplicate appliance copies. **Every drop filter needs a written justification and an owner.**
3. **Route.** Security streams to SecOps; bulky low-value streams optionally to cheap object storage for compliance; dual-run destinations during migration.

Cost patterns that hold up: never sample sources rules count; **trim fields, don't drop events** (stripping a never-queried verbose field often cuts 20–40%); measure per-log-type volume before/after every filter; redact privacy-sensitive fields at the edge, before they leave your network.

### 3.5 Labels, namespaces, RBAC

- **Ingestion labels** are key–value pairs attached at ingestion, searchable and usable in rules — how you scope detections ("production identity only") and split dashboards. Keep a **controlled vocabulary** (`env`, `bu`, `region`, `data_class` with allowed values), documented and enforced in collector templates. Ad-hoc keys (`env`/`environment`/`Env`) break scoping and RBAC.
- **Namespaces** tag assets with their network domain so overlapping private IP ranges (M&A, MSSP customers all on `10.0.0.0/8`) don't collide. If you have no overlapping space, one namespace may suffice; don't invent namespaces as a label substitute.
- **RBAC, two layers.** Feature RBAC via Google Cloud IAM (predefined roles have included `roles/chronicle.admin/.editor/.viewer`, verify current). Data RBAC via scopes built from labels + namespaces ("EU team sees EU data"). Data scopes can't be retrofitted to events that never carried the label — fix the vocabulary before ingestion.

### 3.6 Data-quality monitoring

- **Volume** per log type and collector: alert on zero events beyond expected silence (15 min for EDR/DCs) and >50% drop vs same hour 7 days ago. SecOps exposes ingestion/health dashboards and metrics exportable to Cloud Monitoring (verify current names).
- **Parser failures:** rate of events failing normalization or falling back to a generic type, per log type. A sudden rise = vendor format change; route to the parser owner.
- **Field completeness:** weekly UDM search counting events where a rule-critical field is empty (`principal.ip` on firewall, `target.user.userid` on logons, `target.process.command_line` on launches). Trend the percentage.
- **Latency:** `metadata.event_timestamp` vs `metadata.ingested_timestamp` per source. A 10-minute-window rule over a 30-minute-lag source will miss correlations.
- **Canaries:** for top sources, generate a scheduled synthetic event (test-host scheduled task, canary-account login) and alert if it's *missing* — an end-to-end ingestion→parse→detect check.

> **Interview angle:** "A detection stopped firing after a firewall upgrade. First checks?" — Pipeline health before rule logic: source volume, parser failure rate, and field completeness for the fields the rule tests. Format drift after vendor upgrades is the most common cause of silently broken detections.

## 4. Parsing & normalization (UDM)

### 4.1 The UDM event model

A UDM event has top-level **nouns** (entities) plus descriptive blocks:

- **`metadata`** — `event_type` (enum: `USER_LOGIN`, `PROCESS_LAUNCH`, `NETWORK_CONNECTION`, `NETWORK_DNS`, `NETWORK_HTTP`, `FILE_CREATION`, `GROUP_MODIFICATION`, …), `product_event_type` (vendor's own ID, e.g. Windows Event ID, as a **string**), `vendor_name`, `product_name`, `log_type`, `event_timestamp`, `ingested_timestamp`, `id`.
- **Nouns** — `principal`, `target`, `src`, `intermediary`, `observer`, `about`, each the same structure: `hostname`, `ip`, `port`, `user` (`userid`, `email_addresses`, `windows_sid`), `process` (`pid`, `file.full_path`, `command_line`, `file.sha256`, `parent_process`), `file`, `url`, `asset`, `namespace`.
- **`security_result`** — verdict: `action` (`ALLOW`, `BLOCK`, `QUARANTINE`, `FAIL`, …), `category`, `severity`, `rule_name`, `threat_name`.
- **`network`** — `ip_protocol`, `direction`, `sent_bytes`/`received_bytes`, sub-blocks `dns`, `http`, `email`, `tls`, `dhcp`.
- **`extensions`** — class extras, notably `extensions.auth` (auth mechanism) and `extensions.vulns`.
- **`additional`** — key–value bag for vendor fields with no UDM home. Rules depending on it are parser-specific and less portable.

### 4.2 Noun roles — the concept that breaks the most rules

| Noun | Meaning | Logon example | Process-launch example | Firewall example |
|---|---|---|---|---|
| `principal` | The actor who initiated | Client IP / source workstation | The **parent** process, host, user | Source IP:port |
| `target` | The object acted on | Account logged into + host logged onto | The **newly launched** process | Destination IP:port |
| `src` | Source object in copy/move events | — | — | — |
| `intermediary` | In-path: proxy, NAT, relay | IdP brokering the logon | — | NAT device |
| `observer` | Saw and reported, didn't take part | DC reporting a network logon | EDR sensor (often implicit) | The firewall |
| `about` | Other entities mentioned | — | A referenced file hash | A threat name / URL |

The classic trap: **in a `PROCESS_LAUNCH`, the new process is `target.process` and the parent is `principal.process`.** A rule looking for `vssadmin delete shadows` in `principal.process.command_line` fires only when vssadmin *spawns* something — essentially never. (Our own pack had this bug; the fix is in [rule 6](../../rules/google-secops.md).) Same for logons: the authenticated account is normally `target.user`; `principal` describes where the logon came from. Parsers mostly follow this — verify each critical source against samples (§4.4).

### 4.3 Mapping this repo's generic fields to UDM

| Generic field (our packs) | UDM field | Notes |
|---|---|---|
| `TargetUserName` (logons) | `target.user.userid` | Account being authenticated |
| `SubjectUserName` / `User` (actions) | `principal.user.userid` | Account *doing* the action |
| `source_ip` | `principal.ip` | Repeated field; YARA-L matches if any element matches |
| `dest_ip` / `dest_port` | `target.ip` / `target.port` | Check pre/post-NAT placement per parser |
| `hostname` (activity host) | `principal.hostname` (process/file); `target.hostname` (logons *to* a host) | Also `principal.asset.hostname` after enrichment |
| `Image` (new process) | `target.process.file.full_path` | Launches only; for LSASS access the *accessed* process is target |
| `CommandLine` | `target.process.command_line` | Launches only |
| `ParentImage` | `principal.process.file.full_path` | Some parsers also fill `target.process.parent_process.*` |
| `sha256` | `target.process.file.sha256` / `target.file.sha256` | Launch vs file events |
| `EventID` | `metadata.product_event_type` | String: compare `"4625"`, not `4625` |
| `action`/`result` | `security_result.action` | Failed logons usually `BLOCK` (some parsers `FAIL` — check yours) |
| `url`/`domain` | `target.url` / `target.hostname`; DNS: `network.dns.questions.name` | |
| `user_agent` | `network.http.user_agent` | |

### 4.4 Parsers: CBN, tiers, and the testing workflow

Parsers are written in **CBN** (Configuration-Based Normalization), a Logstash-style `filter { ... }` pipeline (`grok`, `json`, `kv`, `xml`, `csv`, `date`, `mutate`, conditionals) that builds a UDM event and merges it into the output. Three tiers:

| Tier | What it is | When | Ownership cost |
|---|---|---|---|
| Default parser | Google-maintained, auto-updated | Always the starting point | None |
| Parser extension | Small add-on after the default parser filling/overriding specific fields | Default works but misses 1–5 fields | Low; keeps Google updates |
| Custom parser | Full replacement | No default, or default fundamentally wrong for your variant | High; **you stop receiving Google's fixes** |

Rule of thumb: **extension first, custom last.** Keep a parser register (owner + reason per custom parser). And hold the house rule from guide 03: **parsing before normalization** — cut raw into fields faithfully, then map semantics (`principal.ip` must be the *actor's* IP, not "an IP in the log"). SecOps keeps the raw event alongside UDM; it's your evidence and re-parse source when a parser is wrong.

**Parser testing workflow (treat parsers like code):** (1) collect 20–50 raw samples per log type — success/failure variants, IPv4/IPv6, empty fields, Unicode, odd timestamps, largest event; store sanitised in your repo. (2) Write expected UDM values for rule-critical fields — your test oracle. (3) Validate in the parser editor: specific `metadata.event_type` (not `GENERIC_EVENT` where a specific type exists), actor/object in the right nouns. (4) Stage against live traffic; compare field population before/after. (5) Re-run samples after every vendor upgrade.

**Enrichment** sits on top of UDM: asset/identity context (owner, criticality), GeoIP (`*.ip_geo_artifact.location`, verify current paths), TI matches. Enrichment quality bounds UEBA quality — stale ownership data makes analytics confidently wrong.

> **Interview angle:** "Why does normalization matter?" — One rule per behaviour instead of one per vendor, and joins across sources (identity + endpoint + network) become possible because the fields mean the same thing everywhere.

## 5. Detection language (YARA-L 2.0)

### 5.1 Anatomy

```
rule <rule_name> {            // lower_snake_case, unique in the tenant
  meta:                       // free-form key = "value" documentation
  events:                     // predicates over UDM (and entity-graph) records
  match:                      // OPTIONAL: grouping placeholders + time window
  outcome:                    // OPTIONAL: computed variables shown on the detection
  condition:                  // REQUIRED: which event variables / thresholds must hold
  options:                    // OPTIONAL: engine options (e.g. allow_zero_values = true)
}
```

**`meta`** — make these keys mandatory by convention: `author`, `description`, `severity`, `priority`, `mitre_attack_tactic`, `mitre_attack_technique` (technique IDs only, comma-separated — tooling reads it for coverage), `reference` (the generic rule it translates), `false_positives`, `version`.

**`events`** — predicates on **event variables** (`$fail`, `$ok`): `$var.<udm path> <op> <value>`, implicitly ANDed, groupable with `and`/`or`/`not`. Key constructs: **placeholders** join events (`$fail.principal.ip = $src_ip` and `$ok.principal.ip = $src_ip`); **regex** `$e.target.process.command_line = /vssadmin.*delete/ nocase` (negation is `not $e.field = /re/`, never `!= /re/`); **reference lists** `$e.principal.ip in cidr %trusted_cidrs`; **functions** (`strings.lower`, `net.ip_in_range_cidr`, `timestamp.get_hour`, `math.geo_distance` — verify current catalogue).

**`match`** — `$placeholder over <window>` (`10m`, `1h`, `2d`); default hop window, or sliding anchored on a pivot (`$user over 1h after $first_event`) — needed for "A then B" and missing-event logic. Max window historically ~48h (verify current).

**`outcome`** — per-detection variables. With a `match` section they must be **aggregations** (`count`, `count_distinct`, `sum`, `min`, `max`, `avg`, `array_distinct`); constants wrapped too (`$risk_score = max(80)`). Single-event rules may assign plain expressions. `$risk_score` is reserved: it feeds entity risk (§8). Counting tip: in multi-event joins, `count($fail.metadata.id)` can inflate; `#fail` in `condition` or `count_distinct(...)` is safer.

**`condition`** — `$e` (≥1), `#e >= 10` (distinct events), `!$ok` (none; needs sliding window), outcome thresholds.

### 5.2 Rule shapes

| Shape | Structure | Use for |
|---|---|---|
| Single-event | One variable, no `match` | Atomic high-confidence behaviours (shadow-copy deletion) |
| Multi-event | ≥2 variables joined by placeholders + window | Sequences: fail→success, create-user→add-to-admin |
| Aggregation | One variable + window + thresholds | Spraying, beaconing, exfil volume |
| Entity-joined | Event var + entity-graph var (`$g.graph...`) | IOC matching, crown-jewel/privileged scoping |
| Composite | Rules over prior detections (verify current availability) | Risk-based alerting thresholds |

### 5.3 Risk-based alerting

1. **Contributor rules** — noisy but meaningful (first-seen admin tool, off-hours logon): live but **not alerting**, modest `$risk_score` (10–40), outcome naming the entity (`$user`, `$host`).
2. **Entity risk** aggregates contributions + curated UEBA analytics per user/asset (§8).
3. **Threshold rules** alert when accumulated signal crosses a line (composite rules if available, else a multi-event rule requiring several distinct contributor behaviours in 24h).

Scoring bands: 10–40 contributor (never alert alone) · 50–70 suspicious (alert with corroboration/critical asset) · 80–100 high confidence (alert directly). If everything scores 90, nothing does.

### 5.4 Reference lists and data tables

Named lists referenced with `%name`: **string**, **regex**, **CIDR** types. Use for allowlists (backup agents, VPN egress), watchlists (privileged accounts), self-curated IOC sets. Newer tenants offer **data tables** (multi-column joins, e.g. user→department→manager; verify current). Conventions: prefix `soc_`, name for what it *is* (`soc_vpn_egress_cidrs`), description carries **owner + review date**, allowlist the most specific attribute (signed path + service account > hostname > IP range).

### 5.5 Tuning, testing, lifecycle

Tuning order of preference: tighten logic → structured exclusion (reference list) → raise thresholds → narrow scope with labels. Lowering severity hides the problem. Curated detections can't be edited but support exclusions (verify current name) — same owner/expiry discipline. Testing: **editor test run** (fastest loop) → **retrohunt 30–90 days** for precision (§9) → **benign trigger** positive test in a lab (12 bad passwords on a test account; `vssadmin delete shadows` on a disposable VM). A rule that has never fired on a known positive is untested. Store rules as `.yaral` files in Git with the generic-rule reference in `meta`; deploy via API/tooling after review (verify current tooling). Measure precision per rule monthly; <30% for two months → rework or demote to contributor.

> **Interview angle:** "How do you test a YARA-L rule before production?" — Editor test run for syntax/logic, retrohunt over 30–90 days for precision, a benign-trigger positive test, then live with alerting off, review matches, promote. Never straight to paging.

### 5.6 Worked example U1 — brute force followed by successful logon (multi-event)

*Translates:* [Windows pack rule 1](../../rules/windows.md) · *ATT&CK:* T1110.001 · *Same rule in:* [QRadar](ibm-qradar.md) · [FortiSIEM](fortisiem.md) · [Wazuh](wazuh.md) · [Pack version](../../rules/google-secops.md)

```yara
rule soc_brute_force_then_success {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "10+ failed logons then a success for one user in 10 minutes"
    severity = "HIGH"
    mitre_attack_technique = "T1110.001"
    reference = "rules/windows.md (brute force then success)"
    false_positives = "Stale saved credentials on a second device; expired service-account password retrying"
    version = "1.0"

  events:
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $fail.target.user.userid = $user

    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $ok.target.user.userid = $user

    $ok.metadata.event_timestamp.seconds > $fail.metadata.event_timestamp.seconds

  match:
    $user over 10m

  outcome:
    $failed_count = count_distinct($fail.metadata.id)
    $source_ips = array_distinct($fail.principal.ip)
    $risk_score = max(80)

  condition:
    $fail and $ok and $failed_count >= 10
}
```

Line by line: two event variables, `$fail` and `$ok`, both `USER_LOGIN` split by `security_result.action`; the placeholder `$user` joins them on `target.user.userid` (the account being authenticated — §4.2); the timestamp predicate forces success *after* failures; `match` groups per user over 10 minutes; `count_distinct` avoids join-inflated counts; `$risk_score = max(80)` because outcomes in match rules must aggregate.

*Sample input:* 12× Windows 4625 for `svc-backup` from 203.0.113.9 in 4 minutes, then one 4624. *Expected:* one detection, `$failed_count = 12`, risk 80. *FPs:* stale saved credentials (success from the user's usual device — check `$source_ips` against the user's history before escalating); expired service-account passwords (exclude by name pattern into a reference list). *Tuning knobs:* threshold 10→20 for noisy estates; window 10m→30m for slow guessing; add `not $fail.principal.ip in cidr %soc_jump_hosts` for jump-host noise. *Validation:* syntax-reviewed against YARA-L 2.0 semantics; run in the rule editor / retrohunt before alerting.

> **Spray variant:** join on `principal.ip` instead of user, require `count_distinct($fail.target.user.userid) >= 10` plus a later `ALLOW` from the same IP, exclude `%soc_trusted_egress_cidrs`. That's the variant that pages; spraying alone is a contributor.

### 5.7 Worked example U2 — shadow-copy deletion (single-event)

*Translates:* [EDR pack rule 1](../../rules/edr-ransomware.md) · *ATT&CK:* T1490 · *Same rule in:* [QRadar](ibm-qradar.md) · [FortiSIEM](fortisiem.md) · [Wazuh](wazuh.md) · [Pack version](../../rules/google-secops.md)

```yara
rule soc_shadow_copy_deletion {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Process launch that deletes or shrinks Volume Shadow Copies or disables Windows recovery (ransomware precursor)"
    severity = "CRITICAL"
    mitre_attack_technique = "T1490"
    reference = "rules/edr-ransomware.md (shadow copy deletion)"
    false_positives = "Backup software rotating snapshots (allowlist signed agent path + service account)"
    version = "1.0"

  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    (
      $e.target.process.command_line = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase or
      $e.target.process.command_line = /vssadmin(\.exe)?["']?\s+resize\s+shadowstorage/ nocase or
      $e.target.process.command_line = /wmic(\.exe)?["']?\s+.*shadowcopy\s+delete/ nocase or
      $e.target.process.command_line = /win32_shadowcopy.*(delete|remove-ciminstance)/ nocase or
      $e.target.process.command_line = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase or
      $e.target.process.command_line = /bcdedit(\.exe)?["']?.*recoveryenabled\s+no/ nocase
    )
    not $e.principal.process.file.full_path in regex %soc_backup_agent_paths

  outcome:
    $hostname = $e.principal.hostname
    $user = $e.principal.user.userid
    $command_line = $e.target.process.command_line
    $parent_process = $e.principal.process.file.full_path
    $risk_score = 95

  condition:
    $e
}
```

The command line is on **`target.process`** (launched process); the parent — what you allowlist — is `principal.process`. The `["']?` catches quoted invocations. Attackers also use caret insertion (`v^ssadmin`); EDR capture usually shows the post-parse child command line, but if yours logs the raw `cmd /c` string, add a companion rule or normalize carets in a parser extension. *Sample input:* Sysmon EID 1, `vssadmin.exe delete shadows /all /quiet`, parent `cmd.exe`. *Expected:* immediate detection, risk 95 — pair with a rehearsed host-isolation playbook; encryption usually follows within minutes. Optional higher-confidence companion: shadow deletion **and** a burst of file renames on the same host in 15 minutes (fewer FPs, fires later — keep both). *Validation:* syntax-reviewed; benign-trigger test on a disposable VM.

### 5.8 Worked example U3 — TI indicator match (entity-joined)

*Translates:* [Firewall pack rule 4](../../rules/firewall-network.md) · *ATT&CK:* T1071.004 · *Same rule in:* [QRadar](ibm-qradar.md) · [FortiSIEM](fortisiem.md) · [Wazuh](wazuh.md) · [Pack version](../../rules/google-secops.md)

```yara
rule soc_ioc_domain_contact {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "DNS query to a domain present in ingested IOC context"
    severity = "HIGH"
    mitre_attack_technique = "T1071.004"
    version = "1.0"

  events:
    $dns.metadata.event_type = "NETWORK_DNS"
    $dns.network.dns.questions.name = $domain
    $dns.principal.hostname = $host

    $ioc.graph.metadata.entity_type = "DOMAIN_NAME"
    $ioc.graph.metadata.source_type = "ENTITY_CONTEXT"
    $ioc.graph.entity.hostname = $domain

  match:
    $host, $domain over 1h

  outcome:
    $ioc_sources = array_distinct($ioc.graph.metadata.product_name)
    $query_count = count_distinct($dns.metadata.id)
    $risk_score = max(80)

  condition:
    $dns and $ioc
}
```

The join is event↔entity-graph on the domain placeholder. `source_type`/`product_name` values depend on how your IOC feed is ingested — inspect a sample entity first (verify current). Filter on indicator confidence/expiry where your feed provides it. Same pattern for IPs (`entity.ip`) and hashes (`entity.file.sha256`). **Prefer Applied Threat Intelligence where licensed** (§7): Google's curated ATI already matches Mandiant indicators, including retroactively. This rule is for indicators *you* ingest (ISACs, partners, own IR). *FPs:* stale indicators, re-registered domains, shared CDN IPs — treat a match as a priority lead: was traffic allowed, did the host execute anything, was the indicator malicious *at event time*?

## 6. Correlation & alert management

Correlation is the multi-event/aggregation machinery of §5.2: placeholders join events, `match` windows group them, outcomes score them. Detections then flow into the SOAR case pipeline (§11): alerts group into **cases** by entity and time proximity (grouping rules are configurable — too aggressive merges distinct incidents, too loose floods analysts; see the [SOAR guide](google-secops-soar.md)). Each detection carries severity, `$risk_score` contribution, outcome fields and the contributing events, so triage starts with evidence attached. Dedup/suppression options exist for noisy-but-valid rules (verify current syntax/placement); prefer widening the match key so one detection covers a burst. Lifecycle discipline: every alert disposition (TP / benign-TP / FP) should be recorded — dispositions are the raw material for rule precision (§10) and the tuning queue.

## 7. Threat intelligence

**Google Threat Intelligence (GTI)** combines **Mandiant** analyst-curated indicators (IPs, domains, URLs, hashes with actor/campaign context and confidence) and **VirusTotal** multi-engine verdicts + relationship data (detection ratios, first-seen, sandbox behaviour, contacted infrastructure). Entitlement depends on package (verify current). Mandiant context is what makes an alert triageable: "infrastructure attributed to a financially motivated actor active against your sector, confidence high" beats "bad IP".

**Applied Threat Intelligence (ATI)** is Google-managed: curated detections continuously match your UDM events against the Mandiant corpus, prioritised by confidence and by whether the observation looks like real activity (successful connection vs blocked DNS) (verify current prioritisation). Operationally: no IOC plumbing, **retroactive matching** against retained history when new indicators publish, exclusions like other curated detections.

**Your own IOCs** arrive as entity context and join via §5.8. Run the full lifecycle:

| Stage | What happens | Discipline |
|---|---|---|
| Ingest | Indicator + type, confidence, source, expiry (ATI automatic; own feeds as context) | Reject no-source/no-confidence; expiry by type (IPs days–weeks, domains weeks–months, hashes long) |
| Match | Live rules + ATI; match on the *observed* field (DNS question, URL host, process hash) | Not "any IP anywhere in the event" |
| Alert | Detection → case with context; VT/Mandiant enrichment in playbook | High-priority **lead**: allowed vs blocked? executed? shared CDN IP? |
| Retrohunt | New high-value indicators hunted across retention | Was it malicious *at event time*? Re-registered domains fake history |
| Retire | Expire/down-score disproven indicators | Track FP rate per feed; a mostly-FP feed is a cost |

> **Interview angle:** "A TI alert fires on a CDN IP. Compromise?" — Not yet: check indicator confidence and type, whether traffic was allowed, what process/host was involved, and whether the IP is shared infrastructure. TI matches are leads with expiry dates, not verdicts.

## 8. UEBA / analytics

SecOps UEBA (exposed as **risk analytics** + a curated UEBA detection category, verify current naming) builds per-entity baselines — logon hours/sources, typical hosts, volumes, first-seen relationships — and aggregates detection `$risk_score` contributions (curated analytics + your YARA-L outcomes) into entity risk. YARA-L **metrics functions** expose some precomputed per-entity statistics inside rules (verify current names/windows). Peer comparison depends on identity/asset context (department, title, asset criticality) from your feeds — confirm peer-group behaviour in your tenant rather than assuming it (verify current).

Tuning UEBA FPs: **fix context before thresholds** (stale departments, service accounts typed as humans — tag service accounts and exclude them from human analytics); keep a change calendar (month-end, patching, onboarding shift baselines); tune per analytic per population, not globally; don't page on UEBA until several weeks of clean identity+endpoint data (common guidance 2–4 weeks minimum, verify current) — the clock starts when critical sources are healthy.

Combining with YARA-L: **YARA-L supplies "what", UEBA supplies "weird for them?"** Contributor rules set `$risk_score` and name the entity in outcomes so risk attributes correctly. Medium-confidence rules (impossible travel) require corroboration: join a UEBA/risk detection for the same user, or raise score via `if()` on privileged/watchlist membership. One scoring scale (§5.3) across custom + curated, or custom rules swamp the analytics. Weekly top-20 risky-entity review during rollout produces the tuning tickets that make baselines trustworthy.

## 9. Threat hunting & retrohunt

Hunting uses **UDM search** (field predicates over the same model rules use) plus entity pages/graphs for pivoting. Three starter hunts:

1. **Rare parent-child process pairs:** `metadata.event_type = "PROCESS_LAUNCH"` grouped by `principal.process.file.full_path` → `target.process.file.full_path`, count ascending — new pairs are hunt leads.
2. **First-seen external destinations per host:** `NETWORK_CONNECTION` where `target.ip` not in your known-good set, grouped by host — scope C2 candidates.
3. **Dormant account activity:** `USER_LOGIN` for accounts with no logon in 90 days (compare windows) — reactivated dormant accounts are a classic intrusion tell.

**Retrohunt** runs a saved rule version over a historical range with identical YARA-L semantics; results are detections, not alerts — nobody gets paged. Triggers:

| Trigger | Retrohunt | Range |
|---|---|---|
| New CVE, public exploitation | Rule for the exploit footprint (request patterns, child processes, post-exploitation tooling) | Earliest credible exploitation → now |
| New IOC set | §5.8 join rule over the indicators | Campaign active period ±30 days |
| New/changed rule | The rule itself, pre-alerting | 30–90 days (precision) |
| Parser fix | Rules depending on corrected fields | The broken-parser period — the only way to find what it hid |
| Incident scoping | Rules from the incident's TTPs | Full retention — find true first access |

Limits: retrohunt sees only retained, *parsed* data (re-normalisation of raw-only events: verify current). Narrow `event_type`/`log_type`/labels early; schedule year-long hunts off-peak (tenant job limits, verify current). Record rule version, range, match count and conclusion in the case — "we looked and found nothing" is evidence only if recorded. Save productive hunts as rules (§5.5 lifecycle).

## 10. Dashboards & reporting

SecOps has been moving from Looker-embedded dashboards to **native dashboards built on YARA-L search/statistics queries** (verify current; both may exist). Some packages include/add **BigQuery export** of UDM, entity graph, detections and ingestion metrics (verify current entitlements/schemas) — from BigQuery, Looker/Looker Studio build executive reporting and joins with HR/CMDB/ticketing data. Partition-filter BigQuery queries on event date; scans cost money. Case metrics (acknowledge/close times) live on the SOAR side — dashboards must pull case data or MTTR is unmeasurable.

Define these 10 metrics once, publish definitions beside the dashboard, never change a definition silently:

| # | Metric | Definition | Direction |
|---|---|---|---|
| 1 | MTTD | Mean (first alert − earliest malicious event), confirmed incidents | ↓ |
| 2 | MTTA | Mean (acknowledged − alert created) by severity; track P90 | ↓ |
| 3 | MTTC | Mean (containment − alert created), confirmed incidents | ↓ |
| 4 | Alert volume / analyst-shift | Human-routed alerts ÷ shifts, by severity | fatigue signal |
| 5 | Rule precision | TP ÷ (TP+FP) per rule, 30d, from dispositions | <30% → rework |
| 6 | Escalation rate | Tier-1 cases escalated ÷ tier-1 cases | both extremes suspect |
| 7 | Automation rate | Cases enriched/closed by playbook ÷ cases | ↑ enrichment |
| 8 | Source health SLA | Critical log types in latency/volume band ÷ critical log types, daily | ≥99% |
| 9 | Parser quality | Events normalised to specific type with rule-critical fields populated | drift shows here first |
| 10 | ATT&CK coverage | Techniques with ≥1 live *tested* rule ÷ prioritised techniques | ↑ tested only |

For coverage, this repo generates a MITRE ATT&CK Navigator layer from the packs: `python3 tools/attack_layer.py .` (documented coverage). Export your tenant's live rules with `meta.mitre_attack_technique` and run the same aggregation for *deployed* coverage; the difference is your deployment backlog.

## 11. SOAR / automation

SecOps SOAR turns detections into cases: grouping, enrichment playbooks, approval-gated containment (isolate host, disable user, purge email), SLA timers, closure metrics. The full treatment — case lifecycle, playbook patterns, an end-to-end phishing walkthrough, and which playbook each of our 14 rules triggers — is in the **[Google SecOps SOAR deep-dive](google-secops-soar.md)**. The one-paragraph version: automate enrichment fully, automate containment conditionally (human approval for destructive/irreversible steps), give every playbook failure branches, and feed closure reasons back into the rule-tuning queue.

## 12. Worked investigation walkthrough — "Night Shift"

**Scenario (shared across all four platform guides):** 02:10 — RDP/VPN brute force against `svc-backup`; success from a foreign IP; LSASS access on the host; `vssadmin delete shadows`; outbound connection to a TI-listed IP. Fires U1 (§5.6), the LSASS rule, U2 (§5.7) and U3 (§5.8) in order.

1. **02:14 — U1 detection → case.** 14 failed logons for `svc-backup` from 203.0.113.9, then a success. The case opens with outcome fields attached (`failed_count`, `source_ips`, risk 80). Enrichment playbook adds: asset criticality of the target host (`SRV-BACKUP01`, the backup server — high; internal 10.0.5.23), VirusTotal/Mandiant verdict on 203.0.113.9 (known scanning infrastructure), `svc-backup`'s normal logon pattern (service account, normally only from the backup VLAN — this source is new).
2. **Pivot: user → host → process.** On the `svc-backup` entity page: logons only from backup VLAN for 90 days until tonight. On the host timeline: success at 02:13, then a `PROCESS_OPEN` on `lsass.exe` by an unsigned binary at 02:16 (LSASS detection, risk 95, same case via grouping).
3. **02:17 — U2 fires.** `vssadmin delete shadows /all /quiet`, parent `cmd.exe`. Ransomware-precursor playbook: host isolation via EDR is approval-gated for servers — analyst approves in one click (evidence is overwhelming), user `svc-backup` disabled, triage package snapshotted.
4. **Scope with retrohunt + UDM search.** Hunt: all logons from 203.0.113.9 (30 days), all hosts where `svc-backup` authenticated (24h), DNS queries to the U3 domain estate-wide. U3 detection at 02:19 (host resolved a TI-listed domain, resolving to 203.0.113.66, *before* isolation completed — DNS was cached/queued) confirms C2 intent; retrohunt shows no other host resolved it in 90 days.
5. **Contain & close.** Firewall block on 203.0.113.9 + domain (reference-list update with expiry), `svc-backup` password rotated, host rebuilt from gold image (LSASS access = assume credential theft estate-wide for that account). Case closed: root cause "internet-exposed RDP with weak service-account password", closure reason feeds tuning: U1 threshold fine; new contributor rule proposed (service account logon from non-service VLAN); RDP exposure ticket to network team. MTTD 4 min, MTTC 9 min — recorded for §10 metrics.

> **Interview angle:** "Walk me through triaging a brute-force-success alert." — Confirm the success is real and anomalous for the account (source, device, hour), pivot user→host→process for post-logon activity, scope the source IP across the estate and history, contain the account/host proportionate to evidence, then close with root cause and a tuning ticket.

## 13. Implementation roadmap

Standard section phases (8 weeks; small estates can compress Phases 3–4 into Weeks 5–6). Assumptions: 2,000–10,000 endpoints, hybrid AD + Entra/Okta, 1–2 clouds, SOC of 4–8, tenant provisioned.

**Phase 0 (Week 0) — decisions expensive to change:** label vocabulary, namespace plan, data-RBAC scopes, retention/residency sign-off; source inventory ranked by detection value with named owners; Bindplane Server + gateway pair built; change tickets for agents.

**Ingestion priority (with rationale):** 1) Identity — most intrusions use valid credentials; UEBA's clock starts here. 2) EDR telemetry (not alerts-only). 3) Cloud audit — high impact, low volume. 4) Email audit — phishing + BEC mailbox rules. 5) DNS/proxy — C2 + IOC matching (edge-filter the volume). 6) Firewall key zones. 7) Long tail by threat model.

| Phase | Ingestion | Parsers & data quality | Detection | UEBA/TI | Dashboards/SOAR |
|---|---|---|---|---|---|
| 1 (Wk 1–2) Foundations | Identity + EDR; cloud audit + email | Sample sets + expected-field lists; completeness search | Curated detections on, alerting off; **Wave 1 identity** rules ([Entra](../../rules/entra-id.md), [AD](../../rules/active-directory.md), [Windows](../../rules/windows.md) identity rules) retrohunted 30–90d | UEBA baseline clock starts; ATI on, alerting off | Pipeline-health dashboard; daily data-quality stand-up |
| 2 (Wk 3–4) Parsing & use cases | DNS, proxy; firewall key zones | Parser extensions for gaps; canaries live; parser register | **Wave 2 endpoint/ransomware** ([EDR pack](../../rules/edr-ransomware.md), Windows, Linux) → retrohunt → promote high-confidence; **Wave 3 network/email/cloud** | First weekly top-risk review; own-IOC feed connected | Alert→case mapping; universal enrichment playbook |
| 3 (Wk 5–6) Hardening | Long tail only if waves on track | Field completeness ≥95% on rule-critical fields | Promote waves by precision; RBA contributor rules live | Risk reviews → tuning tickets | Containment playbooks (approval-gated); SOC ops dashboard (metrics 1–9) |
| 4 (Wk 7–8) Response & reporting | Freeze, stabilise | Parser/label audit; prune drop filters | Tabletop + purple-team the §5.6–5.8 rules + top-10 pack rules with benign triggers | UEBA alerting on for reviewed analytics only | Go-live review; metric baselines; first monthly report; coverage heatmap |

**Staffing (mid-size):** platform/ingestion engineer 1 (Bindplane/OTel, TLS syslog, cloud IAM, CBN, regex); detection engineer 1–2 (YARA-L, UDM, ATT&CK, Git); SOAR engineer 0.5–1 (Python, REST, change control); analysts per coverage model (UDM search fluency); TI analyst 0.5. Training priority for everyone: the principal/target model (§4.2).

## 14. Tuning & pitfalls

| Pitfall | Symptom → cause → fix |
|---|---|
| Parser debt | Year-two maintenance swamp → casual custom parsers → extension-first, parser register, regression samples |
| Label sprawl | Scoping/RBAC/dashboards break → ad-hoc label keys → controlled vocabulary enforced in collector templates |
| Curated-rule flood | Queue drowned in week 1 → every category alerting day one → enable alerting-off, review, exclude, then alert per category |
| Cost surprises | Bill shock → firewall/DNS volume, cloud data-plane, debug syslog → model volume per source, edge-filter, weekly volume review for 2 months |
| Alerts-only connectors | Process/mailbox rules never fire → connector pulls vendor alerts, not telemetry → positive-test every connector |
| Untested rules | Silent non-detection → rule never fired on a known positive → benign triggers + retrohunt evidence before alerting |
| Wrong-noun rules | Rule matches nothing (or the wrong entity) → principal/target confusion (§4.2) → sample-driven field verification |
| TI as truth | Wrongful blocks/incidents → stale/shared indicators → confidence filters, expiry, lead-not-verdict handling (§7) |

## 15. Migration notes (to SecOps from QRadar / FortiSIEM / Wazuh / Splunk / Sentinel)

**Translate by intent, not syntax:** for each legacy rule write behaviour, entities, window, threshold, exclusions in platform-neutral form (our packs are already in that form), then express against UDM. Sigma→YARA-L backends exist in pySigma; treat output as a draft (verify current maturity). Gemini-assisted rule drafting: same review rigour (verify current).

| Legacy construct | SecOps equivalent | Notes |
|---|---|---|
| Splunk `stats … by X` + `where`; Sentinel `summarize` | `match` + outcome aggregations + condition thresholds | Direct |
| `transaction`/sequence logic | Multi-event rule with timestamp ordering | Bounded windows only |
| Lookups / watchlists / QRadar reference sets | Reference lists; data tables; entity context | Re-home ownership + review dates |
| QRadar building blocks | Contributor rules feeding risk; reference lists | No direct "building block" object |
| Offenses / incidents grouping | SOAR case + alert grouping logic | Redesign grouping; don't copy it |
| Splunk ES risk framework | `$risk_score` + entity risk + composite rules | Rescale to one scheme (§5.3) |
| KQL `join` over arbitrary tables | Placeholder joins; entity-graph joins | Must share placeholders in a bounded window |

**What doesn't translate:** very long lookbacks (14–30d) exceed match-window limits → redesign as contributor+risk, scheduled retrohunt, or BigQuery job; arbitrary subsearch pipelines → split into rules or move analytics to BigQuery; legacy ML features (Sentinel Fusion, Splunk MLTK, QRadar UBA) → map intent to SecOps UEBA and re-baseline; raw-field rules → budget parser-extension work; search-time extractions/custom properties → move to ingest-time parser extensions. **Dual-run** the top 20 detections 2–4 weeks and investigate every divergence — each exposes a parser, field or logic assumption.

## Things that change

Verify before building on any of these (last verified 2026-12):

| Topic | Current understanding | Why it drifts |
|---|---|---|
| Naming | Chronicle → Google SecOps (2024); `roles/chronicle.*` persists | Rebrands ripple slowly |
| TI branding | Mandiant + VirusTotal = Google Threat Intelligence (2024); entitlement per package | Packaging changes |
| Packages/pricing | Standard/Enterprise/Enterprise Plus historically; metering varies | Never state prices |
| Retention | ~12 months default historically; extended available | Contract-dependent |
| Forwarder | Bindplane-based recommended; legacy Chronicle forwarder exists | Support status changes |
| Ingestion API | Moving to Google Cloud–style REST; ~1 MB/request historically | Method names/quotas evolve |
| YARA-L features | Data tables, composite rules, `math.geo_distance`, metrics functions, suppression, ~48h window cap | Quarterly language releases |
| Dashboards | Native YARA-L-query dashboards replacing Looker-embedded | Transitional |
| UEBA | "Risk analytics", curated UEBA category, entity-risk windows | Names/internals not stable contracts |
| AI features | Gemini in SecOps (search, rule drafting, case summaries) | Package/region availability varies |
| Field paths | `ip_geo_artifact.location.*`, `region_coordinates`, IOC `source_type` values | Enrichment/parser versions |
| ATT&CK IDs | e.g. T1098.007 relatively new | ATT&CK releases ~2×/year; pin your version |

## Summary

SecOps bets on three things: normalize everything into UDM, detect with YARA-L over that model, and keep enough history to hunt backwards. Implementation succeeds in the same order: priority data in cleanly (forwarders, feeds, APIs — with labels, buffering and health monitoring), parsers you can trust (extensions before customs, samples as tests), detections translated by intent and proven by retrohunt, Mandiant/VirusTotal intelligence and UEBA risk layered on top, and cases/playbooks closing the loop with honest metrics. Skip the data-quality steps and no detection language will save you.

**Next:** the [YARA-L rule pack](../../rules/google-secops.md) — 14 detections with UDM fields and false positives explained — then the [SOAR deep-dive](google-secops-soar.md). Compare platforms in the [section index](README.md).

## Further reading

- Google SecOps documentation (cloud.google.com / Google SecOps docs portal — verify current URLs)
- UDM field reference and YARA-L 2.0 language reference (in-product docs)
- Bindplane documentation (bindplane.com)
- MITRE ATT&CK (attack.mitre.org) — pin the version you map against
