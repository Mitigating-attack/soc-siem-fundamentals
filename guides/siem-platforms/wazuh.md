# Wazuh — Platform Guide

Last verified: 2026-12

> **At a glance**
> - **Deployment:** Self-hosted open-source SIEM/XDR (on-prem, cloud VM, Docker, Kubernetes), or Wazuh Cloud (managed SaaS). Agent-first design with an OSSEC heritage.
> - **Data model:** Decoded fields. Windows events land as `win.*` fields, syslog as static fields (`srcip`, `user`, …) plus dynamic fields your decoders name. There is no single enforced schema like UDM; the indexer stores alerts under `data.*`.
> - **Detection language:** XML rules chained with `if_sid` / `if_group`, correlated with `frequency` + `timeframe` + `if_matched_sid`, matched with OSRegex/OSMatch or PCRE2, enriched with CDB lists and MITRE tags.

> **Where it shines**
> - Host telemetry: FIM (syscheck), SCA/CIS checks, inventory, and vulnerability detection come from the same agent that ships the logs.
> - Testability: it is free and runs in Docker, so every rule in this guide can be exercised with `wazuh-logtest` before it ever pages anyone.
> - Cost shape: no per-agent or per-GB licence metering in the open-source core (verify current), so collecting one more log source never triggers a licence conversation.

> **Where it hurts**
> - Correlation is a counting engine, not a query language: no distinct-count, no joins, no absence detection in the rule engine itself. Several detections in the companion pack are honest approximations, and the guide says so where that happens.
> - There is no native case object. Alerts are indexer documents; grouping, assignment, and closure live in TheHive/Shuffle or your ticketing system.
> - Scale is your problem: indexer shards, manager clustering, and ruleset performance at volume are engineering you own (or buy back via Wazuh Cloud/support, verify current).

This guide targets **Wazuh 4.x** (the 4.14 line was the current stable series at verification; verify current). It deliberately does not describe 5.x features. The companion detection pack is [rules/wazuh.md](../../rules/wazuh.md), and the sample logs for the three worked examples live in [tests/wazuh/](../../tests/wazuh/README.md).

## 1. Architecture & deployment models

Wazuh has four moving parts, and almost every design decision is about how many of each you run:

- **Agent** — on Windows/Linux/macOS endpoints: collects event-channel and log data, runs FIM (syscheck), SCA, Syscollector inventory, rootcheck, and active-response scripts. It initiates the manager connection, so hosts need no inbound Wazuh ports.
- **Manager** — `wazuh-remoted` receives agent traffic, `wazuh-authd` enrols agents, `wazuh-analysisd` decodes and runs the ruleset, `wazuh-modulesd` runs cloud/API wodles, REST API serves dashboard/automation. Analysis is streaming, as events arrive: a rule engine first, search platform second.
- **Indexer** — OpenSearch fork. Filebeat ships alerts (optionally archives) into daily `wazuh-alerts-4.x-*` indices; state data lives in `wazuh-states-*` (verify current naming).
- **Dashboard** — OpenSearch Dashboards fork with Wazuh modules (Security events, Integrity monitoring, SCA, Vulnerabilities, MITRE ATT&CK) over Discover-style search.

```mermaid
flowchart LR
    subgraph Endpoints
        A1[Wazuh agent<br/>Windows + Sysmon]
        A2[Wazuh agent<br/>Linux + auditd]
        A3[Agentless / syslog<br/>firewalls, network]
    end
    subgraph Manager["Wazuh manager (cluster: master + workers)"]
        R[wazuh-remoted<br/>1514] --> AN[wazuh-analysisd<br/>decoders + rules]
        AU[wazuh-authd<br/>1515] --> R
        AN --> AR[Active response]
        AN --> IN[Integratord<br/>VT / Slack / webhooks]
    end
    A1 --> R
    A2 --> R
    A3 -->|syslog 514| R
    AN --> FB[Filebeat] --> IX[(Wazuh indexer<br/>OpenSearch cluster)]
    IX --> DB[Wazuh dashboard]
    DB -->|REST API| Manager
    IN --> SOAR[Shuffle / TheHive]
```

**Deployment models.** Single-node (all components on one host, or Docker) is the lab/small-estate shape — and how to learn the platform, since logtest and the ruleset behave identically there. Production separates the clusters: indexer nodes shard/replicate alert indices under ISM retention; manager clustering (master + workers behind a load balancer) scales analysis, with cluster state synchronised master→workers (verify current). Two sizing drivers dominate: **EPS into analysisd** (every event is decoded and matched on the manager) and **indexed volume × retention** (archives via `logall_json` make the indexer the bill, §14). Measure EPS and alert rate for two weeks, then size from evidence — vendor quickstart sizing (verify current) is a starting point, not a capacity plan.

> **Interview angle:** "Decoder vs rule — what's the difference?" — A decoder turns a raw log line into named fields; a rule is a condition over those fields that assigns a level and decides whether an alert exists. Debugging order is always decoder first: if the field isn't extracted, no rule can see it.

## 2. Licensing & cost model

The core (agent, manager, indexer, dashboard) is free under GPLv2 (OpenSearch-derived parts carry Apache 2.0; verify current): no per-agent fee, no seat cost, no ingestion metering self-hosted (verify current). You never choose between collecting a source and staying in licence — cost moves to retention and analyst time, where it belongs.

What costs money: **infrastructure** (indexer storage/memory, manager CPU, backups — grows with retention, not licence tiers); **people** (upgrades, cluster health, decoder/rule maintenance — the dominant cost on small teams, and under-budgeting it is how deployments decay); **optional vendor spend** — Wazuh Cloud (SaaS sized by agents/retention, verify current) buys back operations, paid support tiers (verify current) buy an SLA. Confirm current plan structure before budgeting.

Traps: `logall_json` "just in case" with no ISM policy; hot retention far beyond the investigation window; and "free means no owner" — an unpatched, untuned Wazuh is deferred cost with interest.

## 3. Integration mechanisms

Wazuh collects four ways: the **agent** (log files, Windows event channels, FIM/SCA/inventory, command output), **syslog** to the manager (agentless network devices), **API wodles** run by `wazuh-modulesd` (cloud and SaaS pulls), and **integrations** (`wazuh-integratord`) that push alerts out to external systems. The table below is the onboarding map; the gotchas column is where projects actually lose weeks.

| Source category | Mechanism | Protocol / notes | Gotchas |
|---|---|---|---|
| Windows | Agent, `eventchannel` blocks | Security/System/Application default; add Sysmon, PowerShell channels explicitly | Decodes to dynamic `win.*` fields — correlation needs `same_field` (§5). Filter Sysmon volume in the Sysmon config, not after collection |
| Linux | Agent, log files + auditd | `auth.log`/`secure`, journald, app logs; auditd feeds FIM who-data | sshd populates static `srcip`/`user`, so `same_srcip` works. Audit policy is yours to write |
| Network / firewall | Syslog to manager (514), or agent on a collector | One decoder per format (U3) | UDP loss is silent: prefer TCP, monitor source silence (§14), decode into static `srcip`/`dstip` |
| Cloud IaaS | API wodles: AWS, Azure, GCP | Scheduled pulls with cloud credentials | Minutes of latency, not streaming; per-account credential scoping is its own project (verify current coverage) |
| SaaS / IdP | Office 365/Graph, GitHub wodles (verify current) | API pull | IdP detections depend on API exposure — hence the pack swaps MFA fatigue for an FIM showcase |
| EDR | Coexist: collect its logs, or run Wazuh for FIM/SCA beside it | Syslog/JSON/file | Decide which tool owns which telemetry; avoid double-collecting channels |
| Email | Indirect: gateway syslog / M365 audit | — | Not an email-security platform; phishing detection lives in data you feed it |
| Outbound | `integratord`: VirusTotal, Slack, PagerDuty, webhooks; Shuffle/TheHive | Alert JSON out | VirusTotal free quota is small (verify current) — lookups selective (new-file hashes), never per-alert |

Enrolment gates everything: agents authenticate to `wazuh-authd` (1515), then talk to `wazuh-remoted` (1514). Centralised `agent.conf` by agent group pushes FIM/SCA/log config at fleet scale — and groups are your blast-radius control: pilot every change on a canary group.

## 4. Parsing & normalization

Wazuh analysis runs in three phases. **Pre-decoding** extracts the syslog header (timestamp, hostname, program name) with no configuration. **Decoding** runs the matching decoder to extract fields. **Rule matching** evaluates the ruleset against the decoded event. When an alert is missing, walk the phases in order — `wazuh-logtest` prints all three, which is why it is the centre of the testing loop below.

**The data model, honestly.** Wazuh enforces no single schema. Syslog-style decoders populate *static* fields (`srcip`, `dstip`, `srcport`, `dstport`, `user`, `srcuser`, `dstuser`, `id`, `url`, `action`, `status`, `extra_data`, …) plus any *dynamic* fields a decoder names in `<order>`. Windows EventChannel events decode into dynamic `win.system.*` / `win.eventdata.*` fields (`targetUserName`, `ipAddress`, `logonType`, `commandLine`, …); JSON logs go through the stock `json` decoder (`<plugin_decoder>JSON_Decoder</plugin_decoder>`) and flatten into dotted fields. In the indexer, alert fields sit under `data.*` beside `agent.name`, `rule.id`, `rule.level`, `rule.groups`.

So **normalization is a convention you maintain**: two sources can call one concept `srcip` and `win.eventdata.ipAddress`, and correlation tags care deeply about the difference (§5). The shared sub-guide (00-common-concepts) shows one 4625 normalised four ways; in Wazuh it is a `win.*` document whose failure is rule 60122 and success sibling is 60106.

**Decoders.** An XML block with a `name`. A *parent* claims a family of lines cheaply (`<program_name>`/`<prematch>`); *children* (`<parent>` set) run only after the parent matches, extracting fields via `<regex>` captures + `<order>` names. Exactly two levels deep — a child cannot be a parent. Custom decoders live in `/var/ossec/etc/decoders/local_decoder.xml`; never edit stock files (upgrades overwrite them).

Worked example — our billing API writes:

```text
2026-12-09T02:10:11Z WARN billing-api: auth_failed user=svc-backup src=203.0.113.9 reason=bad_password
```

The parent claims anything from `billing-api`; the child extracts the fields. Note the deliberate choice to name the captures `user` and `srcip` — the static field names — so stock correlation tags (`same_user`, `same_srcip`) and CDB lookups work on this source without extra plumbing:

```xml
<!-- /var/ossec/etc/decoders/local_decoder.xml -->
<decoder name="billing-api">
  <prematch>^\d+-\d+-\d+T\d+:\d+:\d+Z \w+ billing-api: </prematch>
</decoder>

<decoder name="billing-api-auth-failed">
  <parent>billing-api</parent>
  <prematch offset="after_parent">auth_failed </prematch>
  <regex offset="after_prematch">user=(\S+) src=(\S+) reason=(\S+)</regex>
  <order>user, srcip, extra_data</order>
</decoder>
```

The parent's `<prematch>` is a cheap gate (one regex, no captures). The child's `offset="after_parent"` / `offset="after_prematch"` keep its expressions short; `<order>` maps captures to `user`, `srcip`, `extra_data`. Decoder regexes default to OSRegex (`\d`, `\w`, `\S`); add `type="pcre2"` for PCRE2. A `<regex>` requires a `<prematch>` or `<program_name>` on the decoder or its parent.

If the app can emit JSON, skip this: ship `<log_format>json</log_format>`, let `JSON_Decoder` flatten keys, match fields in rules. A decoder is a regex you maintain forever; structured logging deletes that maintenance.

**The logtest loop.** `wazuh-logtest` (CLI, dashboard Ruleset Test, or API) prints all three phases for one line: paste a real sample → check decoder and fields → check rule ID/level → adjust. Keep samples in version control (`tests/wazuh/` is the pattern) and re-run after every ruleset/version change. Two facts matter for §5: correlation state persists *within a session*, so multi-event examples are fed line-by-line in one session; and level-0 matches are discarded immediately and cannot feed `if_matched_sid` (use level ≥ 1, plus `<options>no_log</options>` if it must stay silent).

> **Interview angle:** "How do you onboard a custom application log?" — Prefer JSON from the app (zero decoder work). Otherwise: parent decoder to claim the lines, child decoders to extract fields into static names where possible, a level-0 grouping rule with child rules per event type, and every sample line committed as a logtest fixture before alerting is enabled.

## 5. Detection language

A rule is an XML block: `id`, `level` (0–16), conditions, `<description>`, usually `<group>` and `<mitre>` tags. Custom rules live in `/var/ossec/etc/rules/local_rules.xml` inside a `<group name="local,...">` wrapper, IDs **100000–120000**. To change a stock rule, copy it locally with `overwrite="yes"` — but chaining conditions (`if_sid` family) are not overwritten, so structural changes need child rules (§14).

**Levels in practice.** 0 = ignored (suppression/grouping, never alerts). 3 = successful/authorised (default `log_alert_level` is 3, so 3+ alerts). 5 = user error (missed password). 7–9 = bad-word/first-seen/invalid-source context. 10 = multiple user errors (brute-force pattern). 12 = high importance. 14 = high-importance security event, usually correlated. 15 = severe attack. Treat levels as routing: email and active response key off them.

**Chaining.** `<if_sid>`/`<if_group>` make a rule evaluate only events a parent rule/group matched. `<field name="..." type="pcre2">` tests a decoded field (default OSRegex; `negate="yes"` inverts). `<match>`/`<regex>` test raw text; `<decoded_as>` anchors a tree to a decoder. `<mitre><id>T1110.001</id></mitre>` tags technique — a claim, not coverage; coverage is data + rule + test.

**Correlation.** Composites add `frequency` + `timeframe` (seconds) and count earlier matches via `<if_matched_sid>`/`<if_matched_group>`, constrained by `same_srcip`, `same_user`, `same_dstip`, or `<same_field>win.eventdata.ipAddress</same_field>` for dynamic fields (`different_field` = must differ). Tag caution: current 4.x docs list `same_srcip`; some stock rules/older docs use `same_source_ip` for the same static field — confirm in your ruleset (verify current). `timeframe` without `frequency` is a lookback ("fire if the referenced rule matched in the last N seconds") — the shape of stock 40112, "Multiple authentication failures followed by a success" (success group + `if_matched_group authentication_failures` + same source IP, 240s, level 12).

**CDB lists.** Compiled key:value files under `/var/ossec/etc/lists/`, registered in `<ruleset>` in `ossec.conf`, consulted via `<list field="dstip" lookup="address_match_key">etc/lists/ti-bad-ips</list>`. Lookups: `match_key`, `not_match_key`, `match_key_value` (value regex via `check_value`), `address_match_key` (IP-aware; prefix keys like `198.51.100.:` cover a /24), plus negations. Lists load at analysisd start — a changed list needs a manager restart (verify current).

Base SIDs below were checked against 4.x documentation and 4.14-era sources; SIDs drift, so re-confirm each parent in `/var/ossec/ruleset/rules/` before relying on it.

### U1 — Brute force followed by a successful logon (Windows 4625 → 4624)

Stock anchors: **60122** = logon failure (4625), **60106** = logon success (4624), **60204** already correlates repeated failures at level 10. Our chain adds what stock 40112 cannot reliably do on Windows: it correlates on static `srcip`, but EventChannel carries the address in `win.eventdata.ipAddress` — so Windows needs `same_field`.

```xml
<group name="local,authentication,">
  <!-- Step 1: one remote logon failure (child of stock 60122) -->
  <rule id="100101" level="5">
    <if_sid>60122</if_sid>
    <field name="win.eventdata.logonType">^(3|10)$</field>
    <description>Windows remote logon failure for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <group>authentication_failed,</group>
  </rule>

  <!-- Step 2: brute-force pattern — 10 failures, same user + source, 5 min -->
  <rule id="100102" level="10" frequency="10" timeframe="300">
    <if_matched_sid>100101</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>Multiple Windows logon failures for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,attack,</group>
  </rule>

  <!-- Step 3: success within 10 min of the pattern, same user + source -->
  <rule id="100103" level="14" timeframe="600">
    <if_sid>60106</if_sid>
    <if_matched_sid>100102</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>Brute-force logon succeeded: $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
    <group>authentication_success,attack,</group>
  </rule>
</group>
```

Line by line:

- **100101** narrows 60122 to logon types 3 (network) and 10 (RDP). Level 5, and ≥ 1 by necessity: level-0 matches cannot feed `if_matched_sid`. `$(field)` interpolates decoded values into the description.
- **100102** counts: tenth 100101 match in 300s, pinned by two `same_field` constraints to one source *and* one account. (Frequency has had off-by-N quirks across versions — calibrate in logtest.)
- **100103** fires on the success: `if_sid 60106` selects 4624s, `if_matched_sid 100102` + `timeframe="600"` looks back ten minutes, `same_field` requires shared source/account. Level 14: a guessed password that worked is an incident.

**Sample input** (one failure line; the fixture repeats it ten times, then a success — full lines in `tests/wazuh/u1-windows-brute-force.log`):

```json
{"win":{"system":{"eventID":"4625","channel":"Security","computer":"SRV-BACKUP01"},"eventdata":{"targetUserName":"svc-backup","ipAddress":"203.0.113.9","logonType":"10","status":"0xc000006a"}}}
```

**Expected alert:** failures 1–9 → rule 100101 (level 5); 10th failure → rule 100102 (level 10); the 4624 success → rule 100103 (level 14, "Brute-force logon succeeded: svc-backup from 203.0.113.9").

**False positives:** user mistyping then remembering; helpdesk reset tests; stale service credentials later fixed. Check whether the success source is the account's usual device/network.

**Tuning:** raise `frequency` for noisy estates; level-0 child of 100101 for known scanners (§14); add a lower-threshold variant for privileged accounts — careful attackers stay under ten.

**SSH variant.** sshd populates static `srcip`/`user`, so `same_srcip`/`same_user` apply. Stock anchors: 5760 (failed, existing user), 5710 (invalid user), 5715 (success), 5763 (8× 5760 in 120s); stock 40112 covers "5763 then success" — the custom value is counting invalid-user failures too:

```xml
<rule id="100111" level="10" frequency="10" timeframe="300">
  <if_matched_group>authentication_failed</if_matched_group>
  <same_srcip />
  <description>sshd: multiple authentication failures from $(srcip)</description>
  <mitre><id>T1110.001</id></mitre>
  <group>authentication_failures,attack,</group>
</rule>
<rule id="100112" level="14" timeframe="600">
  <if_sid>5715</if_sid>
  <if_matched_sid>100111</if_matched_sid>
  <same_srcip />
  <description>sshd: brute-force login succeeded for $(dstuser) from $(srcip)</description>
  <mitre><id>T1110.001</id><id>T1078</id></mitre>
  <group>authentication_success,attack,</group>
</rule>
```

> **Validation status:** Syntax-reviewed; XML well-formedness validated in-repo; run wazuh-logtest on your version before production.

### U2 — Shadow-copy deletion (ransomware precursor, Sysmon EID 1)

Stock anchors: **61600** classifies informational Sysmon events; children **61603–61617** select EIDs 1–15 in order — **61603** = EID 1 (ProcessCreate), **61612** = EID 10 (ProcessAccess; the pack's LSASS rule). No decoder needed: `win.eventdata.commandLine` is already decoded.

```xml
<group name="local,ransomware,">
  <rule id="100201" level="14">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy.*delete|delete-shadowcopy)</field>
    <description>Shadow-copy deletion attempt: $(win.eventdata.commandLine)</description>
    <mitre><id>T1490</id></mitre>
    <group>attack,defense_evasion,</group>
  </rule>
</group>
```

`if_sid 61603` restricts evaluation to Sysmon process creations (immune to Sysmon group-name spelling differences). The PCRE2 `field` covers the common spellings: `vssadmin delete shadows`, `wmic shadowcopy delete`, `Win32_ShadowCopy` deletion, `Delete-ShadowCopy`. Level 14: outside a backup window this command has essentially one author. The description echoes the command line for instant triage.

**Sample input** (`tests/wazuh/u2-shadow-copy-deletion.log`):

```json
{"win":{"system":{"eventID":"1","channel":"Microsoft-Windows-Sysmon/Operational","computer":"SRV-BACKUP01"},"eventdata":{"image":"C:\\Windows\\System32\\vssadmin.exe","commandLine":"vssadmin.exe Delete Shadows /all /quiet","user":"CORP\\svc-backup","parentImage":"C:\\Windows\\System32\\cmd.exe"}}}
```

**Expected alert:** rule 100201, level 14, "Shadow-copy deletion attempt: vssadmin.exe Delete Shadows /all /quiet", MITRE T1490.

**False positives:** backup software pruning snapshots; admins reclaiming disk. Allowlist by parent image + account + window via level-0 child. Honest limit: this catches *named* tools; obfuscated WMI/COM deletion needs companions (LSASS EID 10, mass FIM changes, `bcdedit` recovery tampering) — the pack carries those neighbours.

**Tuning:** sibling rules for `bcdedit /set recoveryenabled no` and `wbadmin delete catalog`, kept separate so each alert names one behaviour.

> **Validation status:** Syntax-reviewed; XML well-formedness validated in-repo; run wazuh-logtest on your version before production.

### U3 — Outbound connection to a known-bad IP (CDB list match)

All three artefacts: decoder, CDB list, rule. Sample line:

```text
Dec  9 02:14:03 fw01 firewall: ALLOW src=10.0.5.23 dst=203.0.113.66 dport=4444 proto=tcp bytes=184320
```

Decoder (`local_decoder.xml`) — captures land in the static fields so the CDB lookup can use `field="dstip"`:

```xml
<decoder name="fw-generic">
  <program_name>firewall</program_name>
  <prematch>^ALLOW |^DENY </prematch>
  <regex>src=(\S+) dst=(\S+) dport=(\d+) proto=(\S+) bytes=(\d+)</regex>
  <order>srcip, dstip, dstport, protocol, extra_data</order>
</decoder>
```

CDB list (`/var/ossec/etc/lists/ti-bad-ips`; register `<list>etc/lists/ti-bad-ips</list>` in `<ruleset>`). Values carry provenance for `match_key_value` filtering; trailing-dot keys cover subnets:

```text
203.0.113.66:c2-feed-2026-12
198.51.100.:scanner-net
192.0.2.44:malware-hosting
```

Rules:

```xml
<group name="local,firewall,">
  <rule id="100301" level="3">
    <decoded_as>fw-generic</decoded_as>
    <match>^ALLOW </match>
    <description>Firewall allowed outbound connection to $(dstip)</description>
    <group>firewall,</group>
  </rule>

  <rule id="100302" level="12">
    <if_sid>100301</if_sid>
    <list field="dstip" lookup="address_match_key">etc/lists/ti-bad-ips</list>
    <description>Outbound connection to threat-intel listed IP $(dstip) from $(srcip)</description>
    <mitre><id>T1071.001</id></mitre>
    <group>attack,threat_intel,</group>
  </rule>
</group>
```

100301 groups allowed flows (level 3). 100302 evaluates only those, then looks up `dstip` with IP-aware `address_match_key` (subnet-prefix keys included); the element text is the list path, which must also be registered in `ossec.conf`. Level 12: an *allowed outbound* flow to a known-bad address means something inside already talked to it.

**Expected alert:** rule 100302, level 12, "Outbound connection to threat-intel listed IP 203.0.113.66 from 10.0.5.23". Unlisted destinations stop at 100301.

**False positives:** stale TI (reassigned addresses), CDN/shared-hosting entries on over-broad feeds, your own red-team infrastructure. Controls: feed hygiene (§7) and a `not_match_key` allowlist for destinations that must never alert.

**Tuning:** split severity by list value (`match_key_value` + `check_value`: C2 → 12, scanners → 7). After updating the list, restart/reload the manager (verify current) and prove it live with a logtest line.

> **Validation status:** Syntax-reviewed; XML well-formedness validated in-repo; run wazuh-logtest on your version before production.

> **Interview angle:** "How do you write a correlation in Wazuh?" — Count first, then sequence: a `frequency`/`timeframe` rule over `if_matched_sid` builds the pattern (ten failures, same user and source), and a second rule on the success event uses `if_matched_sid` with a lookback `timeframe` to require the pattern. On Windows, correlate with `same_field` on `win.eventdata.*`; `same_srcip` only works where the decoder populated the static field.

## 6. Correlation & alert management

Correlation is §5's counting engine: thresholds, bursts, simple sequences. It does not do distinct-value counting (spraying is approximated with `different_field`), absence detection, or multi-hop joins — those live in indexer aggregations, saved hunts (§9), or the case tool. Design for that split.

**Alert lifecycle, honestly.** An alert is an indexer document (`rule.level`, `rule.groups`, `agent.name`, MITRE tags, decoded fields). There is no native case/offense/incident object — no assignment, status, or closure reason. Grouping is a *view* plus an external system of record: Wazuh detects → webhook pushes level-12+ to Shuffle/TheHive → TheHive owns the case → closure reasons feed tuning. Skip the case layer and the first multi-host incident exposes why that fails.

Scoring is the rule level, full stop — no magnitude composite, no accumulating entity risk. Build risk views in the case tool, or route by level: 12+ pages, 10–11 same-day review, 7–9 context, ≤5 telemetry. Deduplication is `ignore` on composites plus email flood controls, set deliberately per rule.

**FIM and SCA** are agent-side state machines whose results flow through the same rules. FIM (syscheck) baselines files/registry keys and reports added/modified/deleted (group `syscheck`; stock IDs in the 550s, verify current). Modes: scheduled scans (default 12h), `realtime="yes"` (inotify/ReadDirectoryChangesW), and `whodata="yes"` — realtime plus *who* changed it (auditd on Linux, SACL on Windows). Who-data turns "authorized_keys changed" into "changed by user X running process Y"; the pack's SSH rule depends on it. Control noise with `ignore`/`nodiff`, `report_changes` diffs only where they earn storage, and mass-change correlation for ransomware behaviour. **SCA** runs CIS-derived YAML checks on the agent, reporting pass/fail and a score (custom policies supported): treat it as drift telemetry for compliance (§10), alerting on score drops and high-value checks flipping to fail — not as a firehose.

**Vulnerability detection** (reworked in 4.8): Syscollector inventory is matched against CVE data aggregated in the Wazuh CTI feed (vendor + NVD sources), indexed for global querying. Package-inventory matching, not a network scanner; its value tracks inventory freshness.

## 7. Threat intelligence

Thin at the centre, strong at the edges. The centre is the **CDB list** (§5, U3): compiled, IP-aware lookups usable as deny lists and allow lists (`not_match_key`). The edges: **VirusTotal** integration (FIM new-file hash → integratord lookup → verdict rule; mind the free quota, verify current), scheduled MISP/commercial-feed exports into CDB format, and Shuffle/Cortex analyzers for triage enrichment.

Run the feed as a pipeline: **ingest** into `key:value` lines with provenance in the value (severity splits via `match_key_value`); **expire** by rebuilding whole lists from source on schedule — March's C2 may be December's hospital; **deploy** with manager restart/reload (verify current) plus a must-match logtest proof; **measure** match rate per feed value (never matches = cost without signal; always matches = probably your CDN).

Standard patterns: outbound-to-listed-IP (U3), listed-IP raising authentication-failure rules, hash-on-new-file, domain lists vs Sysmon EID 22/DNS. Expiry, provenance and the allowlist separate a TI programme from blocklist superstition.

## 8. UEBA / analytics

No native UEBA in 4.x: no per-user risk score, behavioural baselining, or ML anomaly models in core (verify current before repeating in procurement). Say it plainly now, not mid-migration. What exists: **first-seen logic** (level-8 rules, `fts` decoder options) for "first logon from this source" signals; **counting correlations** (§5) approximating authentication-abuse analytics; **indexer analytics you build** (distinct users per source, bytes per agent/hour, rare parent→child pairs) as hunts/scheduled searches with indexer or external alerting (verify current); and **external UEBA** fed by Wazuh data if you own one.

Framing: excellent host telemetry + fast counting engine; behavioural analytics is a layer you add and budget for. Never present a `<mitre>` tag count as analytics coverage.

## 9. Threat hunting

Hunting is Discover/search over alert and archive indices: OpenSearch **DQL** interactively, query DSL/API programmatically. Alerts carry decoded fields, so hunts are fielded from the start — the skill is field spelling per source (`data.win.eventdata.ipAddress` vs `data.srcip`; verify current paths in your index pattern).

Three hunts that pair with this guide's rules:

```text
# H1 — Scope a brute-force success: everything level 10+ on the agent, ±2h around the alert
agent.name: "SRV-BACKUP01" and rule.level >= 10

# H2 — Password-spraying shape: one source failing against many accounts (aggregate targetUserName in the visualisation)
rule.id: 60122 and data.win.eventdata.ipAddress: "203.0.113.9"

# H3 — Shadow-copy neighbours: process creations by the same user on the agent
rule.groups: sysmon_event1 and data.win.eventdata.user: "CORP\\svc-backup"
```

(Group spellings vary by ruleset version — confirm on a known alert, verify current.) Hunt → pattern → rule if the counting engine can hold it, else scheduled indexer search → logtest back-test → promote. Distinct-counts, byte sums and absence checks stay as searches; forcing them into XML produces the pack's flagged approximations.

Archive hunting (`logall_json` on) makes "every logon for this user last week" answerable — bought with indexer storage (§14). Set archive retention separately from alerts; consider cheaper archive storage with alerts kept hot.

## 10. Dashboards & reporting

Modules, not blank canvases: Security events, Integrity monitoring, SCA scores, Vulnerabilities (4.8 global view), MITRE ATT&CK (from rule tags), IT Hygiene/inventory, and compliance mappings carried in rule groups (`pci_dss_10.2.4`, GDPR, HIPAA, NIST 800-53). Custom dashboards are standard OpenSearch Dashboards objects.

Five dashboards a SOC needs: **(1) triage queue** — level 12+, 24h, by `agent.name`/`rule.id`, linked to the case tool; **(2) authentication abuse** — failures and 100102/100103 patterns by source/account; **(3) source health** — events per source with silence detection (§14); **(4) coverage & compliance** — SCA scores, vulnerability counts, FIM volume; **(5) tuning board** — volume per rule ID week over week, suppression hits.

Caveats: the MITRE module counts *tags on rules that fired* — neither coverage nor testing; pair it with the tested-rule inventory before showing auditors. Scheduled reporting exists (verify current); for board reports, export numbers and write the narrative yourself.

## 11. SOAR / automation

Native automation is **active response**: on a matching alert (rule IDs, group, or minimum level) the manager instructs an agent (or itself) to run a script. Two `ossec.conf` blocks define it: `<command>` (what; `timeout_allowed`) and `<active-response>` (when/where: `rules_id`/`rules_group`/`level`, `location`, `timeout` for rollback). Stateful responses revert after the timeout (`firewall-drop` for 600s); stateless fire once. Stock scripts: `firewall-drop`/`firewalld-drop`, `host-deny`, `disable-account`. Custom scripts receive alert JSON and must honour the add/delete protocol.

Safety rules, learned the expensive way by every team that skips them:

- **Never auto-block on low-fidelity rules.** Bind active response to specific high-confidence rule IDs (100103, 100201, 100302 in this guide), not to broad levels or groups, until a rule has weeks of measured precision.
- **Allowlist first.** Populate `white_list` with management networks, monitoring servers, VPN egress and the manager itself. An active-response self-DoS — blocking your own SOC's jump host mid-incident — is a rite of passage to skip.
- **Timeouts always.** Stateful with rollback converts a false positive from an outage into a nuisance.
- **Mind the srcip gap.** Some Windows composite alerts do not populate the static `srcip` field that stock scripts expect (the address lives in `win.eventdata.ipAddress`); test the full alert→script path per rule, and parse the alert JSON in custom scripts rather than assuming fields.
- **Account disable is a business decision.** `disable-account` on a service account can stop production. Require human approval (via Shuffle) for account actions; automate IP blocks and host isolation only where the blast radius is understood.

Beyond the agent, **integratord** pushes alerts to Slack/PagerDuty/VirusTotal/webhooks, and the open-source SOAR pairing is **Shuffle** (enrich → approve → act) + **TheHive** (cases) + Cortex (analyzers). Reference flow: level-14 alert → Shuffle enriches IP/user in TheHive → analyst approves → Shuffle calls Wazuh API/active response or the firewall API → case closes with the tuning note. SOAR here is assembled, not built-in — price the assembly in Phase 4.

> **Interview angle:** "Risks of active response?" — A wrong rule becomes a wrong *action* at machine speed: self-DoS from blocking your own infrastructure, production outages from disabling service accounts, and attacker-triggered blocking (spoofed sources turning your automation into their DoS tool). Controls: high-fidelity rule binding, allowlists, rollback timeouts, and human approval for irreversible actions.

## 12. Worked investigation walkthrough

**Scenario — "Night Shift".** 02:10. An external address (203.0.113.9) brute-forces RDP/VPN authentication against the service account `svc-backup` on `SRV-BACKUP01` — 14 failures by 02:13, when a logon succeeds. Minutes later LSASS is accessed, volume shadow copies are deleted, and the host opens an outbound connection to a threat-intel-listed IP. This is U1, the pack's LSASS rule, U2 and U3 firing in order. Here is the same incident worked in Wazuh's UI.

**02:14 — the alert that matters.** Security events shows level-14 rule **100103**, "Brute-force logon succeeded: svc-backup from 203.0.113.9" (success at 02:13), above rule 100102 (level 10, tenth failure) and the 100101 failure run from 02:10 (14 failures in all). First move: filter to `agent.name: "SRV-BACKUP01"`, widen to ±2h — the agent is Wazuh's closest thing to an incident container, so the timeline is built around it. The webhook has already opened a TheHive case from the level-14 alert; the case is now the system of record. Attach the 100102/100101 alerts as observables.

**02:16 — pivots.** Pivot on `data.win.eventdata.targetUserName: "svc-backup"`: a 4672 special-privileges logon follows the success. Pivot on the user's processes (hunt H3, §9): `cmd.exe` spawns from the RDP session, then rule **100211** (level 12, Sysmon EID 10 LSASS access) fires at 02:16. Credential theft is now assumed: every credential that touched this host is in scope.

**02:17 — impact.** Rule **100201** (level 14): `vssadmin.exe Delete Shadows /all /quiet` under `svc-backup`. FIM corroborates from a second telemetry family — a burst of syscheck modifications minutes later, who-data naming the process. Two independent families telling one story converts suspicion into declaration.

**02:19 — egress.** Rule **100302** (level 12): outbound 10.0.5.23 → 203.0.113.66, TI-matched. Pivot on `data.dstip: "203.0.113.66"` estate-wide: only SRV-BACKUP01. Pivot on `svc-backup` logons without the agent filter: no second host — yet, which is why the hunt stays open after containment.

**Scoping hunt.** Before containment: H1 (all level-10+ on the agent) plus a 7-day success-logon hunt for `svc-backup` from non-baseline sources (archives permitting). Record both queries in the case — a hunt you cannot re-run is an anecdote.

**Containment** (Shuffle playbook; analyst approves two actions, defers one):

1. **Block both IPs** — `firewall-drop` on SRV-BACKUP01 for 203.0.113.9 (stateful, 3600s, allowlist-checked) and a perimeter block for 203.0.113.66. The custom script parses `win.eventdata.ipAddress` from the alert JSON — the srcip gap (§11) is why it was written that way.
2. **Disable `svc-backup`** — human-approved, not automated: it runs production backups, and the business accepts a missed cycle over a live intruder. AD reset/session revocation follows.
3. **Host isolation** — deferred 15 minutes for volatile evidence capture, then isolated via firewall/EDR API (Wazuh has no one-click isolate); the case records who approved the delay.

**Closure.** Host rebuilt (shadow copies and OS trust are both gone), `svc-backup` rotated everywhere, 7-day hunt clean, TI list gains 203.0.113.9 with provenance `night-shift-ir` (rebuilt, restarted, logtest proof in the case). Lessons filed: a privileged-account brute-force variant at frequency 5 would have paged at 02:11; RDP exposure for service accounts is removed at the network layer — no rule should catch what a firewall could have prevented.

> **Interview angle:** "Wazuh has no case object — how do you run investigations?" — Alerts are indexer documents grouped by view (agent, user, time); the case lives in TheHive (or your ITSM), created by webhook from high-level alerts, with Shuffle for enrichment and approved containment. The SIEM detects; the case tool remembers.

## 13. Implementation roadmap

Eight weeks, standard phases. A small estate (single-node, one Windows domain, one firewall) can compress Phases 3–4 into Weeks 5–6; the phase order matters more than the calendar.

| Phase | Weeks | Work | Exit criteria |
|---|---|---|---|
| **Phase 0 — Decisions expensive to change** | Week 0 | Tenancy, retention (alerts vs archives), ISM policy, agent-group/naming conventions, RBAC, case-tool choice, 4.x version pin + upgrade cadence | Signed design note; retention costed vs storage |
| **Phase 1 — Foundations & priority ingestion** | Weeks 1–2 | Clustered manager/indexer/dashboard, agent rollout by group (canary first), Windows Security + Sysmon, Linux auth + auditd, firewall syslog, time sync | Source-health green; correct timestamps; silence alerting live |
| **Phase 2 — Parsing validation & use-case mapping** | Weeks 3–4 | Decoders (JSON first), logtest fixtures per source, field-spelling inventory, map the pack's 10 rules to your data, stock-rule audit | Passing fixture per source; field inventory published |
| **Phase 3 — Detection hardening, TI & baseline** | Weeks 5–6 | U1–U3 + pack in observe mode (paging off), CDB TI pipeline with expiry + restart proof, FIM who-data on crown-jewel paths, SCA, vulnerability detection, 2-week FP baseline | FP rate per rule measured; TI updates proven; FIM noise in budget |
| **Phase 4 — Response, automation & reporting** | Weeks 7–8 | Paging at 12+, active response on high-fidelity rules only, Shuffle/TheHive playbooks (top 3 scenarios), five dashboards (§10), Night Shift tabletop | Tabletop passed; every automation has owner, allowlist, rollback |

## 14. Tuning & pitfalls

The top eight, symptom → cause → fix:

| # | Symptom | Cause | Fix |
|---|---|---|---|
| 1 | Alert flood from one rule | Stock level too high for your estate; chatty Sysmon/FIM source | Level-0 child (`if_sid` parent + benign pattern) suppresses the known-good slice; never fix noise by deleting the detection |
| 2 | Custom rule never fires | Field not decoded; parent SID drifted after upgrade; level-0 sibling claims the event first | Logtest phase by phase; `grep` parent SID in installed ruleset; re-run fixtures after upgrades |
| 3 | Correlation counts wrong | `same_srcip` on Windows (address is `win.eventdata.ipAddress`); version frequency semantics | `same_field` for dynamic fields; calibrate frequency with a logtest sequence |
| 4 | TI list updated, matches unchanged | CDB lists load at analysisd start | Restart/reload (verify current); prove with a must-match logtest line |
| 5 | Indexer disk fills in weeks | `logall_json` without retention discipline; FIM diffs on large files | Separate ISM for alerts vs archives; `nodiff` on bulky paths; measure GB/day per source |
| 6 | 03:00 alert storms | `log_alert_level` lowered globally; no `ignore` on composites | Keep level at 3; set `ignore`; route by level (12+ pages) |
| 7 | Source silently stops | Agent down, UDP loss, wodle credential expiry; absence isn't an event | Source-health dashboard + silence alerting (scheduled search). Treat silence as an incident |
| 8 | Active response blocks wrongly | Broad level/group binding, no allowlist/timeout, missing alert field | Bind to rule IDs, `white_list`, timeouts, test alert→script fields (§11) |

Two daily tools: **level-0 suppression** (child rule, `if_sid` the noisy parent, field test for the benign slice — detection survives) and **`overwrite="yes"`** for stock-rule level/description changes (chaining conditions are not overwritten; structural changes belong in children). Meta-rule: every tuning change ships a fixture proving the suppressed case *and* a still-firing true positive. A suppression without a positive control is a blind spot with paperwork.

> **Interview angle:** "How do you tune a noisy Wazuh rule without disabling it?" — Level-0 child rule scoped to the benign pattern (specific source, account, or parent process), a positive-control fixture proving real attacks still fire, and a tuning-board metric showing volume before/after. Disabling is the last resort, not the first.

## 15. Migration notes

Moving *to* Wazuh from the other three platforms in this section — what translates, what doesn't:

**From Google SecOps.** YARA-L multi-event rules map only for threshold/sequence shapes; UDM discipline becomes your field-spelling inventory (§4); entity risk has no equivalent (§8) — plan the case-tool risk view first. Retrohunt becomes archive hunting, available only if you pay the `logall_json` bill. You gain host-state telemetry (FIM/SCA/vuln) and a home-runnable lab.

**From IBM QRadar.** Building blocks → rule groups/parents; reference sets → CDB lists (mind restart-to-reload); AQL → DQL/DSL, with several rules landing as scheduled indexer searches because AQL aggregation has no rule-engine equivalent. Offenses have no counterpart — the offense-indexing choice reappears as TheHive case grouping. EPS thinking evaporates; retention thinking replaces it.

**From FortiSIEM.** CMDB-driven conditions (device type, business service, criticality) have no native equivalent — approximate with agent groups, critical-asset CDB lists, and case-tool enrichment. Absence/baseline rules become scheduled searches; incident auto-clear becomes case workflow. Threshold/sequence detections, TI lists (→ CDB) and compliance expectations (→ SCA + rule groups) transfer cleanly.

**What never translates:** content depending on the source platform's data-model guarantees, risk scores, or case workflow. Migrate detections as ideas with fixtures, re-express each in Wazuh's dialect, prove with logtest — a rule translated without a fixture was merely transcribed.

### Summary

Wazuh is an agent-first, streaming rule engine over an OpenSearch store: decoders make fields, XML rules count and sequence them, CDB lists add TI, FIM/SCA/vulnerability modules add host state, and active response plus Shuffle/TheHive add the response and case layers the core deliberately lacks. Its economics (free core, costs in infrastructure and people) reward teams willing to own the engineering; its limits (no distinct-count correlation, no UEBA, no case object) punish teams who assume the commercial-SIEM feature list came with the download. Build it in the Phase 0–4 order, test every rule with logtest fixtures, and it earns its place as the lab-grade, production-capable SIEM in this section.

### Further reading

Vendor documentation only:

- Rules syntax (4.10): https://documentation.wazuh.com/4.10/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Decoders syntax: https://documentation.wazuh.com/4.8/user-manual/ruleset/ruleset-xml-syntax/decoders.html
- Rules classification (levels): https://documentation.wazuh.com/current/user-manual/ruleset/rules/rules-classification.html
- Log data collection configuration: https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html
- Detecting a brute-force attack (proof of concept): https://documentation.wazuh.com/4.8/proof-of-concept-guide/detect-brute-force-attack.html
- File integrity monitoring (proof of concept): https://documentation.wazuh.com/current/proof-of-concept-guide/poc-file-integrity-monitoring.html
- Vulnerability detection configuration: https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/configuring-scans.html
