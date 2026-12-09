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

- **Agent** — installed on Windows, Linux, macOS and other endpoints. It collects event-channel and log-file data, runs FIM (syscheck), SCA, Syscollector inventory and rootcheck, and executes active-response scripts. The agent initiates the connection to the manager, so monitored hosts need no inbound ports for Wazuh.
- **Manager (server)** — `wazuh-remoted` receives agent traffic, `wazuh-authd` enrols agents, `wazuh-analysisd` pre-decodes, decodes and runs the ruleset, `wazuh-modulesd` runs the cloud/API wodles, and the REST API serves the dashboard and automation. Analysis happens here, in near-real time, as events arrive — Wazuh is a streaming rule engine first and a search platform second.
- **Indexer** — a fork of OpenSearch. Filebeat ships alerts (and optionally archives) from the manager into daily `wazuh-alerts-4.x-*` indices; state data (inventory, vulnerabilities, FIM) lives in its own `wazuh-states-*` indices (verify current index naming).
- **Dashboard** — a fork of OpenSearch Dashboards with Wazuh modules (Security events, Integrity monitoring, SCA, Vulnerabilities, MITRE ATT&CK, and others) on top of Discover-style search.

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

**Deployment models.** Single-node (manager + indexer + dashboard on one host, or the Docker single-node stack) is the lab and small-estate shape; it is also how you should learn the platform, because `wazuh-logtest` and the full ruleset behave identically there. Production shapes separate the indexer cluster from the manager cluster: indexer nodes shard and replicate the alert indices with ISM retention policies, while manager clustering (one master, multiple workers behind a load balancer for agent connections) scales event analysis. Agents are pointed at the load-balanced manager address; cluster state (agent keys, rules, lists) synchronises from master to workers (verify current cluster behaviour before designing around it).

Two sizing drivers dominate. First, **events per second into analysisd** — every event is decoded and rule-matched on the manager, so noisy sources cost manager CPU before they cost disk. Second, **indexed volume × retention** — alerts are small, but if you enable archives (`logall_json`, §14) you index everything and the indexer becomes the bill. The vendor's quickstart sizing (verify current) is a starting point, not a capacity plan: measure your EPS and alert rate for two weeks, then size shards and retention from evidence.

> **Interview angle:** "Decoder vs rule — what's the difference?" — A decoder turns a raw log line into named fields; a rule is a condition over those fields that assigns a level and decides whether an alert exists. Debugging order is always decoder first: if the field isn't extracted, no rule can see it.

## 2. Licensing & cost model

The Wazuh core — agent, manager, indexer and dashboard — is free and open source under GPLv2 (the OpenSearch-derived components carry their own Apache 2.0 licensing; verify current). There is no per-agent fee, no seat cost, and no ingestion-based metering in the self-hosted platform (verify current). That single fact changes SOC behaviour: you never have to choose between collecting a log source and staying inside a licence, so the cost conversation moves to where it belongs — retention and analyst time.

What actually costs money:

- **Infrastructure.** Indexer storage and memory, manager CPU for analysis, backups, and the network to move logs. This is the self-hosted bill, and it grows with retention, not with licence tiers.
- **People.** Someone owns upgrades, cluster health, decoder/rule maintenance and tuning. On a small team this is the dominant cost, and under-budgeting it is the most common way Wazuh deployments decay.
- **Optional vendor spend.** Wazuh Cloud (managed SaaS, plans sized by active agents and retention, verify current) buys back the operations; paid professional support plans for self-hosters (business-hours and 24/7 tiers, verify current) buy an SLA. Consulting and training are separate again. Confirm current plan structure on the vendor's cloud/support pages before budgeting — plan names and limits change.

Cost traps to name in a design review: enabling `logall_json` archives "just in case" and discovering the indexer bill a quarter later; keeping hot retention far beyond your investigation window because nobody set an ISM policy; and assuming "free" means "no owner" — an unpatched, untuned Wazuh is not free, it is deferred cost with interest.

## 3. Integration mechanisms

Wazuh collects four ways: the **agent** (log files, Windows event channels, FIM/SCA/inventory, command output), **syslog** to the manager (agentless network devices), **API wodles** run by `wazuh-modulesd` (cloud and SaaS pulls), and **integrations** (`wazuh-integratord`) that push alerts out to external systems. The table below is the onboarding map; the gotchas column is where projects actually lose weeks.

| Source category | Mechanism | Protocol / notes | Gotchas |
|---|---|---|---|
| Windows endpoints/servers | Agent, `eventchannel` localfile blocks | Security/System/Application by default; add Sysmon (`Microsoft-Windows-Sysmon/Operational`), PowerShell, and other channels explicitly | EventChannel JSON decodes to `win.system.*` / `win.eventdata.*` dynamic fields — correlation needs `same_field`, not `same_srcip` (§5). Channel volume (especially Sysmon) must be filtered in the Sysmon config, not after collection |
| Linux endpoints/servers | Agent, log files + auditd | `auth.log`/`secure`, journald, application logs; auditd feeds FIM who-data and audit rules | The sshd decoder populates static `srcip`/`user`, so `same_srcip`/`same_user` work here. Audit rules are yours to write; Wazuh ships audit decoders/rules but not your audit policy |
| Network / firewall | Syslog to manager (514 UDP/TCP), or agent on a collector host | One decoder per vendor/format; see the U3 worked example | UDP syslog loss is silent. Prefer TCP, monitor "source stopped sending" (§14), and decode `srcip`/`dstip` into the static fields so CDB lookups and correlation work |
| Cloud IaaS | API wodles: AWS (CloudTrail, VPC Flow, GuardDuty…), Azure, GCP | Manager pulls on a schedule with cloud credentials | Pull intervals mean minutes of latency, not streaming. Credential scoping per account/subscription is a project of its own (verify current module coverage) |
| SaaS / IdP | Office 365 / Microsoft Graph, GitHub and similar wodles (verify current) | API pull | MFA-fatigue and IdP-risk detections depend on what the API exposes; this is why the Wazuh pack swaps MFA fatigue for an FIM showcase |
| EDR / other agents | Usually coexist: collect the EDR's logs/syslog, or run Wazuh for FIM/SCA beside it | Syslog/JSON/file | Two agents means two updaters and two chances to double-collect the same Windows channel. Decide which tool owns which telemetry |
| Email | Indirect: mail gateway syslog, or Microsoft 365 audit via wodle | — | Wazuh is not an email-security platform; phishing detections live in the gateway/IdP data you feed it |
| Outbound integrations | `integratord`: VirusTotal, Slack, PagerDuty, custom webhook scripts; Shuffle/TheHive for SOAR/cases | Alert JSON out | VirusTotal's free API quota is small (verify current limits) — hash lookups must be selective (FIM-new-file hashes), never per-alert |

Agent enrolment deserves one sentence because it gates everything: agents authenticate to `wazuh-authd` (1515) and then talk to `wazuh-remoted` (1514); centralised configuration (`agent.conf` by agent group) is how you push FIM directories, SCA policies and log sources at fleet scale instead of editing endpoints one by one. Agent groups are also your blast-radius control — pilot every config and ruleset change on a canary group first.

## 4. Parsing & normalization

Wazuh analysis runs in three phases. **Pre-decoding** extracts the syslog header (timestamp, hostname, program name) with no configuration. **Decoding** runs the matching decoder to extract fields. **Rule matching** evaluates the ruleset against the decoded event. When an alert is missing, walk the phases in order — `wazuh-logtest` prints all three, which is why it is the centre of the testing loop below.

**The data model, honestly.** Wazuh does not enforce one schema. Syslog-style decoders populate a small set of *static* fields — `srcip`, `dstip`, `srcport`, `dstport`, `user`, `srcuser`, `dstuser`, `id`, `url`, `action`, `status`, `extra_data`, and a few more — plus any *dynamic* fields a decoder names in its `<order>`. Windows EventChannel events arrive as JSON and decode into dynamic fields under `win.system.*` (event ID, channel, provider) and `win.eventdata.*` (the event's payload: `targetUserName`, `ipAddress`, `logonType`, `commandLine`, …). JSON logs generally go through the stock `json` decoder (`<plugin_decoder>JSON_Decoder</plugin_decoder>`) and flatten into dotted dynamic fields. In the indexer, alert fields appear under `data.*` (for example `data.win.eventdata.ipAddress`), alongside `agent.name`, `rule.id`, `rule.level` and `rule.groups`.

The practical consequence: **normalization is a convention you maintain**, not a contract the platform enforces. Two sources can call the same concept `srcip` and `win.eventdata.ipAddress`, and correlation tags care deeply about the difference (§5). The shared sub-guide (00-common-concepts, parsing section) shows one Windows 4625 event normalised four ways across platforms; in Wazuh that event is a `win.*` document whose failure is rule 60122 and whose success sibling is rule 60106.

**Decoders.** A decoder is an XML block with a `name`. A *parent* decoder claims a family of lines cheaply, usually with `<program_name>` or a `<prematch>`; *child* decoders (`<parent>` set) run only if the parent matched, and extract fields with `<regex>` (capture groups) plus `<order>` (the field name for each group, in order). A child cannot itself be a parent — the hierarchy is exactly two levels deep. `<plugin_decoder>JSON_Decoder</plugin_decoder>` handles JSON without regex. Custom decoders live in `/var/ossec/etc/decoders/local_decoder.xml`; never edit the stock decoder files, because upgrades overwrite them.

Worked example — a custom application log. Our billing API writes plain-text lines like:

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

Line by line: the parent's `<prematch>` is a cheap gate — one regex, no captures, evaluated against every line the other top-level decoders didn't claim. The child's `<prematch offset="after_parent">` only searches the text after the parent match, and its `<regex offset="after_prematch">` starts after that, which keeps both expressions short and fast. `<order>` maps capture group 1 → `user`, 2 → `srcip`, 3 → `extra_data`. Decoder regexes default to Wazuh's OSRegex dialect (`\d`, `\w`, `\S`, `\.`); add `type="pcre2"` when you need PCRE2 features. A `<regex>` requires a `<prematch>` or `<program_name>` on the same decoder or its parent.

If the application can emit JSON, skip all of this: ship it with `<log_format>json</log_format>`, let `JSON_Decoder` flatten the keys, and match fields directly in rules. A decoder is a regex you maintain forever; structured logging deletes that maintenance. Choose JSON keys that do not collide with stock decoder/rule assumptions, and confirm in logtest that *your* rule is the one that fires.

**The logtest loop.** `wazuh-logtest` (manager CLI, the dashboard's Ruleset Test, or the API) runs one log line through pre-decoding, decoding and rule matching and prints each phase. The loop is: paste a real sample line → check the decoder name and extracted fields → check the rule ID and level → adjust → repeat. Keep sample lines in version control (this repo's `tests/wazuh/` is the pattern) and re-run them after every ruleset or version change. Two logtest facts matter for §5: correlation state persists *within a session*, so multi-event examples must be fed line-by-line in one session; and a level-0 rule is discarded immediately and cannot feed `if_matched_sid` correlations (use level ≥ 1, with `<options>no_log</options>` if you want it silent).

> **Interview angle:** "How do you onboard a custom application log?" — Prefer JSON from the app (zero decoder work). Otherwise: parent decoder to claim the lines, child decoders to extract fields into static names where possible, a level-0 grouping rule with child rules per event type, and every sample line committed as a logtest fixture before alerting is enabled.

## 5. Detection language

A Wazuh rule is an XML block: an `id`, a `level` (0–16), conditions, a `<description>`, and usually `<group>` and `<mitre>` tags. Custom rules live in `/var/ossec/etc/rules/local_rules.xml` (or your own file in `etc/rules/`), inside a `<group name="local,...">` wrapper, with IDs in the reserved custom range **100000–120000**. To change a stock rule without forking it, copy it locally with `overwrite="yes"` — knowing that `if_sid`/`if_group`-family conditions are not overwritten, so structural changes need a child rule instead (§14).

**Levels in practice.** 0 = ignored (suppression and grouping; scanned first, never alerts). 3 = successful/authorised events (the default `log_alert_level` is 3, so level 3+ becomes alerts). 5 = user-generated errors such as a missed password. 7–9 = bad-word / first-seen / invalid-source events worth context. 10 = multiple user errors — the classic brute-force pattern level. 12 = high-importance event. 14 = high-importance security event, usually correlated. 15 = severe attack, no false positives expected. 16 exists but no stock rule uses it. Treat levels as routing, not truth: email and active response key off levels, so a level is a promise about analyst attention.

**Chaining.** `<if_sid>` makes a rule a child of another rule (it only evaluates events the parent matched); `<if_group>` does the same by group. `<field name="..." type="pcre2">` compares a decoded field against a regex (default dialect is OSRegex; `type="pcre2"` opts into PCRE2, `negate="yes"` inverts). `<match>`/`<regex>` test the raw log text. `<decoded_as>` anchors a rule tree to a decoder. `<mitre><id>T1110.001</id></mitre>` tags the technique for the MITRE dashboard module — a tag is a claim, not coverage; coverage is data + rule + test.

**Correlation.** Composite rules add `frequency` and `timeframe` (seconds) to the `<rule>` element and use `<if_matched_sid>` / `<if_matched_group>` to count *earlier* matches. The `same_*` family constrains those earlier matches: `same_srcip`, `same_user`, `same_dstip`, and — for dynamic fields — `<same_field>win.eventdata.ipAddress</same_field>` (plus `different_field` for "must differ"). Tag-name caution: current 4.x documentation lists `same_srcip`; some stock rules and older docs use `same_source_ip` for the same static `srcip` field. Both spellings appear in the wild — confirm against your installed ruleset with logtest (verify current). A rule with `timeframe` but no `frequency` is a lookback: "fire on this event if the referenced rule/group matched within the last N seconds" — exactly the shape of stock rule 40112, "Multiple authentication failures followed by a success" (`if_group authentication_success` + `if_matched_group authentication_failures` + same source IP, timeframe 240s, level 12).

**CDB lists.** A CDB list is a compiled key:value text file (`key:` or `key:value`, one per line) stored under `/var/ossec/etc/lists/`, registered in the `<ruleset>` block of `ossec.conf`, and consulted from a rule with `<list field="dstip" lookup="address_match_key">etc/lists/ti-bad-ips</list>`. Lookups: `match_key` (exact), `not_match_key` (allowlist inversion), `match_key_value` (key + value regex via `check_value`), `address_match_key` (IP-aware, with prefix keys like `198.51.100.:` covering a /24), and their negations. Lists load when analysisd starts, so a changed list needs a manager restart (verify current) — automate the restart or your "updated" feed is fiction.

The three worked examples below are the section's shared use cases (U1–U3), written in Wazuh's dialect. Base rule IDs were checked against the 4.x ruleset documentation and current 4.14-era sources; SIDs drift between releases, so re-confirm each parent in your installed ruleset (`grep` the ID in `/var/ossec/ruleset/rules/`) before relying on it.

### U1 — Brute force followed by a successful logon (Windows 4625 → 4624)

Stock anchors: rule **60122** is the Windows logon-failure rule (Event ID 4625) and rule **60106** is the Windows logon-success rule (4624); stock rule **60204** already correlates repeated 60122 failures into a level-10 "multiple logon failures" alert. Our custom chain adds what stock 40112 cannot reliably do for Windows: 40112 correlates on the static `srcip`, but EventChannel events carry the address in the dynamic field `win.eventdata.ipAddress`, so the Windows chain must correlate with `same_field`.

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

- **100101** narrows stock 60122 to logon types 3 (network) and 10 (RemoteInteractive/RDP), the remote-attack surface. It stays at level 5 and — critically — at level ≥ 1, because level-0 matches are discarded and cannot feed `if_matched_sid`. The `$(field)` syntax interpolates decoded values into the description.
- **100102** is the counting rule: `frequency="10" timeframe="300"` with `if_matched_sid 100101` fires on the tenth matching failure inside five minutes, and the two `same_field` constraints pin the count to one source address *and* one account. (Frequency semantics have historically had off-by-N quirks between versions — calibrate the exact count in logtest on your version.)
- **100103** fires on the success event itself: `if_sid 60106` selects 4624 successes, `if_matched_sid 100102` with `timeframe="600"` looks back ten minutes for the brute-force pattern, and the `same_field` pair requires the success to share the pattern's source and account. Level 14 because a guessed password that worked is an incident, not a statistic.

**Sample input** (one failure line; the fixture repeats it ten times, then a success — full lines in `tests/wazuh/u1-windows-brute-force.log`):

```json
{"win":{"system":{"eventID":"4625","channel":"Security","computer":"WIN-SRV01"},"eventdata":{"targetUserName":"svc-backup","ipAddress":"203.0.113.9","logonType":"10","status":"0xc000006a"}}}
```

**Expected alert:** failures 1–9 → rule 100101 (level 5); 10th failure → rule 100102 (level 10); the 4624 success → rule 100103 (level 14, "Brute-force logon succeeded: svc-backup from 203.0.113.9").

**False positives:** a user mistyping then remembering; a helpdesk password-reset test; a service with a stale credential that an admin then fixes. Triage checks whether the success source is the account's usual device/network before escalating.

**Tuning:** raise `frequency` for noisy estates, add a level-0 child of 100101 for known scanner sources (by `ipAddress` field, §14), and consider a second, lower-threshold variant for privileged accounts (`targetUserName` in an admin list) — careful attackers stay under ten.

**SSH variant.** The sshd decoder populates static `srcip`/`user`, so the same idea uses `same_srcip`/`same_user`. Stock anchors: 5760 (authentication failed, existing user), 5710 (invalid user), 5715 (authentication success), 5763 (8× 5760 in 120s brute force), and stock 40112 already covers "5763 then success" — the custom value is counting invalid-user failures too:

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

> **Validation status:** Syntax-reviewed; validate with wazuh-logtest on your version (parent will test).

### U2 — Shadow-copy deletion (ransomware precursor, Sysmon EID 1)

Stock anchors: rule **61600** classifies informational Sysmon events, and its children **61603–61617** select Sysmon Event IDs 1–15 in order — so **61603** is Sysmon EID 1 (ProcessCreate) and **61612** is EID 10 (ProcessAccess, used by the LSASS rule in the pack). No decoder is needed: EventChannel JSON already exposes `win.eventdata.commandLine`.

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

Line by line: `if_sid 61603` restricts evaluation to Sysmon process-creation events (cheap, and immune to Sysmon group-name spelling differences between versions). The single PCRE2 `field` test covers the four common spellings of the technique — `vssadmin delete shadows`, `wmic shadowcopy delete`, WMI `Win32_ShadowCopy` deletion via PowerShell, and the `Delete-ShadowCopy` cmdlet pattern. Level 14: outside a backup-maintenance window this command has essentially one author. The description echoes the full command line so the alert is triageable without opening the raw event.

**Sample input** (`tests/wazuh/u2-shadow-copy-deletion.log`):

```json
{"win":{"system":{"eventID":"1","channel":"Microsoft-Windows-Sysmon/Operational","computer":"WIN-SRV01"},"eventdata":{"image":"C:\\Windows\\System32\\vssadmin.exe","commandLine":"vssadmin.exe Delete Shadows /all /quiet","user":"CORP\\svc-backup","parentImage":"C:\\Windows\\System32\\cmd.exe"}}}
```

**Expected alert:** rule 100201, level 14, "Shadow-copy deletion attempt: vssadmin.exe Delete Shadows /all /quiet", MITRE T1490.

**False positives:** backup software pruning snapshots, and admins reclaiming disk space. Both are schedulable and attributable: allowlist by parent image + account + maintenance window with a level-0 child, never by deleting the rule. Note the honest limit: this catches the *named* tools. Ransomware that deletes shadows through direct WMI/COM calls with obfuscated command lines needs the companion signals (Sysmon EID 10 LSASS access, mass FIM changes, `bcdedit /set recoveryenabled no`) — the pack carries those neighbours.

**Tuning:** add a sibling rule for `bcdedit` recovery tampering and one for `wbadmin delete catalog`; keep them separate rules so each alert names one behaviour.

> **Validation status:** Syntax-reviewed; validate with wazuh-logtest on your version (parent will test).

### U3 — Outbound connection to a known-bad IP (CDB list match)

This example needs all three artefacts: a decoder (firewall syslog → static `srcip`/`dstip`), a CDB list (the TI feed), and the rule. Sample firewall line:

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

CDB list (`/var/ossec/etc/lists/ti-bad-ips`, registered as `<list>etc/lists/ti-bad-ips</list>` inside `<ruleset>` in `ossec.conf`). Keys are unique; the value carries provenance so `match_key_value` variants can filter by feed or confidence later. A trailing-dot key covers a subnet:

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

Line by line: 100301 is the grouping rule for allowed flows (level 3 — visible, not paging). 100302 only evaluates allowed flows, then performs the CDB lookup: `field="dstip"` takes the decoded destination, `lookup="address_match_key"` does IP-aware matching including the subnet-prefix keys, and the element text is the list path (which must also be registered in `ossec.conf`). Level 12 because a TI match on an *allowed outbound* flow means something inside already talked to a known-bad address.

**Expected alert** for the sample line: rule 100302, level 12, "Outbound connection to threat-intel listed IP 203.0.113.66 from 10.0.5.23". A flow to an unlisted address stops at 100301.

**False positives:** stale TI (the address was reassigned), shared hosting/CDN addresses on over-broad feeds, and your own red-team infrastructure. The controls are feed hygiene (§7): expiry, provenance values, and a `not_match_key` allowlist rule for known-good destinations that must never alert.

**Tuning:** split severity by list value with `match_key_value` + `check_value` (for example, C2 feed → level 12, scanner feed → level 7), and remember the operational step everyone forgets: **restart the manager (or reload per your version's documented procedure, verify current) after updating the list**, then prove the new list is live with a logtest line before trusting it.

> **Validation status:** Syntax-reviewed; validate with wazuh-logtest on your version (parent will test).

> **Interview angle:** "How do you write a correlation in Wazuh?" — Count first, then sequence: a `frequency`/`timeframe` rule over `if_matched_sid` builds the pattern (ten failures, same user and source), and a second rule on the success event uses `if_matched_sid` with a lookback `timeframe` to require the pattern. On Windows, correlate with `same_field` on `win.eventdata.*`; `same_srcip` only works where the decoder populated the static field.

## 6. Correlation & alert management

Wazuh correlation is the counting engine you met in §5: composite rules over matched rule IDs/groups within a timeframe, constrained by `same_*`/`different_*` field equality. That covers thresholds, bursts, and simple sequences (pattern-then-event). It does not cover distinct-value counting (password spraying is approximated with `different_field`, see the pack), absence ("expected event stopped"), or multi-hop joins (user → host → process → IP). Those live one layer up, in indexer aggregations, saved hunts (§9), or the SOAR/case tool — design for that split instead of fighting the rule engine.

**Alert lifecycle, honestly.** An alert is an indexer document with `rule.level`, `rule.groups`, `agent.name`, MITRE tags and the decoded fields. There is no native case, offense or incident object: no assignment, no status workflow, no closure reason inside Wazuh itself. Grouping is therefore a *view* (dashboard filters by `agent.name`, `rule.groups`, time window) plus an external system of record. The standard pattern is: Wazuh detects → integratord/webhook pushes level-12+ alerts to Shuffle or directly to TheHive → TheHive owns the case (observables, tasks, closure) → closure reasons feed the tuning queue. Teams that skip the case layer end up triaging in dashboard tabs, and the first multi-host incident exposes why that fails.

Scoring is the rule level, full stop. There is no magnitude-style composite (relevance × severity × credibility) and no entity risk score accumulating across alerts. If you want risk accumulation, build it in the case tool (alert count per agent/user over a window) or accept level-based routing: levels 12+ page, 10–11 queue for same-day review, 7–9 enrich context, ≤5 are telemetry. Deduplication is `ignore` on composite rules (suppress re-firing for N seconds after a match) plus flood controls on email alerts; both are per-rule knobs you set deliberately, not defaults you inherit.

Two more native capabilities belong in this section because analysts ask about them as "correlation": **FIM** (syscheck) and **SCA** are agent-side state machines whose results arrive as events and then flow through the same rules. FIM baselines files/registry keys (hashes, permissions, owner, timestamps) and reports added/modified/deleted via the syscheck rule family (group `syscheck`; stock IDs in the 550s — verify current in your ruleset). Three watch modes: scheduled scans (default 12h), `realtime="yes"` (inotify/ReadDirectoryChangesW, seconds), and `whodata="yes"` — realtime plus *who* changed it, from auditd on Linux and SACL auditing on Windows. Who-data is the difference between "authorized_keys changed" and "authorized_keys changed by user X running process Y"; the pack's SSH persistence rule depends on it. Control noise with `ignore`/`nodiff` for volatile paths, `report_changes` diffs only where they earn their storage, and mass-change correlation (many FIM events, one agent, short window) for ransomware behaviour. **SCA** runs CIS-benchmark-derived checks from YAML policies on the agent and reports pass/fail per check with a score; custom policies let you encode your own baseline. Treat SCA as configuration-drift telemetry that feeds compliance reporting (§10), not as an alerting firehose: alert on score drops and on specific high-value checks flipping to fail.

**Vulnerability detection** (reworked in 4.8) completes the picture: Syscollector inventory from agents is matched on the manager/indexer side against CVE data aggregated into the Wazuh CTI feed (vendor and NVD sources), and results are indexed for global querying across endpoints. It is package-inventory matching, not a network scanner — it finds known-vulnerable installed software, not exposed services — and its value rises or falls with inventory freshness.

## 7. Threat intelligence

Wazuh's TI story is deliberately thin at the centre and strong at the edges. The centre is the **CDB list** (§5, U3): fast, compiled, IP-aware lookups that any rule can consult, usable as deny lists (IOC match) and allow lists (`not_match_key`). The edges are integrations: the **VirusTotal** integration (FIM extracts a new file's hash, integratord queries VirusTotal, a follow-up rule alerts on malicious verdicts — mind the free-tier API quota, verify current, and cache/select aggressively), custom webhook integrations to MISP or a commercial feed (export IOCs into CDB format on a schedule), and Shuffle/Cortex analyzers for on-demand enrichment during triage.

Operating a CDB feed well is a small pipeline, and each step has a failure mode:

1. **Ingest** — pull the feed (MISP export, vendor list, internal blocklist) into `key:value` lines; keep provenance in the value (`feed-name:confidence:date` style) so rules can split severity with `match_key_value`.
2. **Expire** — TI decays. Rebuild the list from source on a schedule rather than appending forever; an IP that was C2 in March may be a hospital in December. Whole-list rebuilds make expiry automatic.
3. **Deploy** — write the list file, then restart/reload the manager per your version's procedure (verify current) and prove the new list is live with a logtest line that should match.
4. **Measure** — track match rate per feed value. A feed that never matches is cost without signal; a feed that matches constantly is probably matching your CDN.

Matching patterns to standardise: outbound-to-listed-IP (U3), inbound-from-listed-IP on authentication failures (raise 100101-style rules), hash-on-new-file (FIM + VirusTotal or a hash CDB list with `match_key`), and domain lists against Sysmon EID 22 / DNS logs. IOC expiry, provenance and the allowlist are what separate a TI programme from a blocklist superstition.

## 8. UEBA / analytics

There is no native UEBA in Wazuh 4.x: no per-user risk score, no behavioural baselining engine, no ML anomaly models in the core platform (verify current before repeating this in a procurement document). Saying so plainly is better than discovering it mid-migration. What exists instead:

- **First-seen logic** in the ruleset tradition (level 8 "first time seen" rules, `fts` decoder options) — crude but useful for "first logon from this source" style signals.
- **Counting correlations** (§5) that approximate behaviour analytics for authentication abuse: bursts, spraying approximations, success-after-failure.
- **Indexer-side analytics you build**: aggregations over `wazuh-alerts-*` and state indices (distinct users per source IP, bytes per agent per hour, rare parent→child process pairs) saved as hunts or scheduled searches, with alerting via the indexer's alerting features or an external scheduler (verify current).
- **External UEBA** fed by Wazuh alerts/inventory if the organisation already owns one.

The honest framing for stakeholders: Wazuh gives you excellent host telemetry and a fast counting engine; behavioural analytics is a layer you add. Budget for that layer (people or product) if UEBA is a stated requirement, and do not let a `<mitre>` tag count be presented as analytics coverage.

## 9. Threat hunting

Hunting happens in the dashboard's Discover/search over the alert and archive indices, using OpenSearch **DQL** (Dashboards Query Language) for interactive work and the OpenSearch query DSL/API for programmatic hunts. Because alerts carry decoded fields, hunts are fielded from the start — the skill is knowing which field spelling each source uses (`data.win.eventdata.ipAddress` for Windows, `data.srcip` for syslog-decoded sources; verify current field paths in your index pattern).

Three hunts that pair with this guide's rules:

```text
# H1 — Scope a brute-force success: everything level 10+ on the agent, ±2h around the alert
agent.name: "WIN-SRV01" and rule.level >= 10

# H2 — Password-spraying shape: one source failing against many accounts (aggregate targetUserName in the visualisation)
rule.id: 60122 and data.win.eventdata.ipAddress: "203.0.113.9"

# H3 — Shadow-copy neighbours: process creations by the same user on the agent
rule.groups: sysmon_event1 and data.win.eventdata.user: "CORP\\svc-backup"
```

(Group spellings such as `sysmon_event1` vary by ruleset version — confirm the exact group on a known alert before building a hunt on it, verify current.) The workflow that turns hunts into detections: hunt in DQL → find the pattern → express it as a rule if the counting engine can hold it (§5) or as a scheduled indexer search if it needs aggregation → back-test the rule with logtest fixtures → promote. Hunts that need distinct-counts, byte sums or absence checks stay as scheduled searches; forcing them into XML rules produces the approximations flagged in the pack.

Archive hunting is the other half: if `logall_json` is enabled, non-alert events are searchable too, which is what makes "show me every logon for this user last week" answerable. That capability is bought with indexer storage (§14) — decide retention for archives separately from alerts, and consider forwarding archives to cheaper storage while keeping alerts hot.

## 10. Dashboards & reporting

The dashboard ships modules rather than blank canvases: Security events (alert triage and trends), Integrity monitoring (FIM events and inventory), SCA (policy scores per agent), Vulnerabilities (the 4.8 global view), MITRE ATT&CK (technique coverage from rule tags), plus IT Hygiene/inventory views and compliance-oriented reporting (PCI DSS, GDPR, HIPAA, NIST 800-53 mappings ride along in rule groups such as `pci_dss_10.2.4`). Custom dashboards and visualisations are standard OpenSearch Dashboards objects over the same indices.

The five dashboards a SOC actually needs, mapped to Wazuh:

1. **Triage queue** — level 12+ alerts, last 24h, grouped by `agent.name` and `rule.id`, with a link out to the case tool. If analysts live anywhere, it is here.
2. **Authentication abuse** — 60122/100101 failures and 100102/100103 patterns by source and account; this is the spraying/brute-force weather map.
3. **Source health** — events per agent/source over time with silence detection. A source that stops sending is an incident until proven otherwise (§14).
4. **Coverage & compliance** — SCA scores, vulnerability counts by severity, FIM change volume; the management-report surface.
5. **Tuning board** — alert volume per rule ID week over week, top noisy rules, level-0 suppression hits. Tuning without this view is guesswork.

Reporting caveats: MITRE coverage visualisations count *tags on rules that fired*, which is neither coverage nor testing — pair the module with the pack's tested-rule inventory before showing it to auditors. Scheduled PDF/email reporting exists via the dashboard's reporting features (verify current); for board-grade reports, export the numbers and write the narrative yourself.

## 11. SOAR / automation

Wazuh's native automation is **active response**: when an alert matches a configured trigger (rule IDs, rule group, or minimum level), the manager instructs an agent (or itself) to run a script. Two blocks in the manager's `ossec.conf` define it: `<command>` (what to run; `timeout_allowed` yes/no) and `<active-response>` (when and where: `rules_id`/`rules_group`/`level`, `location` local/server/defined-agent/all, `timeout` for rollback). Stateful responses revert after the timeout (the classic `firewall-drop` block-for-600s); stateless ones fire once. Stock scripts include `firewall-drop`/`firewalld-drop`, `host-deny` and `disable-account`; custom scripts in any language receive the alert JSON and must honour the add/delete (apply/rollback) protocol.

Safety rules, learned the expensive way by every team that skips them:

- **Never auto-block on low-fidelity rules.** Bind active response to specific high-confidence rule IDs (100103, 100201, 100302 in this guide), not to broad levels or groups, until a rule has weeks of measured precision.
- **Allowlist first.** Populate `white_list` with management networks, monitoring servers, VPN egress and the manager itself. An active-response self-DoS — blocking your own SOC's jump host mid-incident — is a rite of passage to skip.
- **Timeouts always.** Stateful with rollback converts a false positive from an outage into a nuisance.
- **Mind the srcip gap.** Some Windows composite alerts do not populate the static `srcip` field that stock scripts expect (the address lives in `win.eventdata.ipAddress`); test the full alert→script path per rule, and parse the alert JSON in custom scripts rather than assuming fields.
- **Account disable is a business decision.** `disable-account` on a service account can stop production. Require human approval (via Shuffle) for account actions; automate IP blocks and host isolation only where the blast radius is understood.

Beyond the agent, **integratord** pushes alerts to Slack/PagerDuty/VirusTotal and custom webhooks, and the open-source SOAR pairing is **Shuffle** (playbooks: enrich → approve → act) with **TheHive** (cases) and Cortex (analyzers). The reference flow for this guide's rules: level-14 alert → Shuffle workflow enriches the IP/user in TheHive → analyst approves containment → Shuffle calls the Wazuh API/active response or the firewall API → case closes with the tuning note attached. That is the SOAR this platform has: assembled, not built-in — price the assembly honestly in the roadmap (§13, Phase 4).

> **Interview angle:** "Risks of active response?" — A wrong rule becomes a wrong *action* at machine speed: self-DoS from blocking your own infrastructure, production outages from disabling service accounts, and attacker-triggered blocking (spoofed sources turning your automation into their DoS tool). Controls: high-fidelity rule binding, allowlists, rollback timeouts, and human approval for irreversible actions.
