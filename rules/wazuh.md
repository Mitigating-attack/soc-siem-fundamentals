# Rule Pack — Wazuh (XML)

> Part 23 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives — and each is expressed as Wazuh 4.x XML for `local_rules.xml`. These are translations of this repository's platform-neutral detections into Wazuh's dialect, so you can see how one detection idea is spelled in decoders, rule chains and CDB lists. Read the companion guide, [Wazuh Platform Guide](../guides/siem-platforms/wazuh.md), for the concepts behind them (decoders, levels, correlation, CDB lists, active-response safety).

How to use this pack: place the rules in `/var/ossec/etc/rules/local_rules.xml` (custom IDs **100000–120000**), place the U3 decoder in `/var/ossec/etc/decoders/local_decoder.xml`, register the CDB list in `ossec.conf`, then validate every rule with `wazuh-logtest` against the fixtures in [`tests/wazuh/`](../tests/wazuh/README.md) before enabling paging or active response. Base rule IDs (60122, 60106, 61603, …) were checked against the Wazuh 4.x ruleset documentation and 4.14-era sources; SIDs drift between releases, so re-confirm each parent in your installed ruleset (`grep` the ID in `/var/ossec/ruleset/rules/`). Thresholds are starting points — baseline them against your estate.

> **Validation status:** Syntax-reviewed; XML well-formedness validated in-repo; run wazuh-logtest on your version before production. Frequency semantics and `same_srcip`/`same_source_ip` tag spelling vary across 4.x versions (verify current); Windows correlation here uses `same_field` on `win.eventdata.*` because EventChannel events do not populate the static `srcip` field.

Pack notes: MFA fatigue is swapped for SSH `authorized_keys` modification (Rule 10) — Wazuh needs an IdP integration for MFA telemetry, while FIM who-data is native and deserves a showcase. Rules 8 and 9 carry honest fit notes: Wazuh's counting engine approximates both, and the indexer-side hunt is the stronger implementation.

## 1. Brute-force logon that succeeded (U1)

- **Detects:** Ten failed remote Windows logons for one account from one source in five minutes, followed by a successful logon for the same account and source within ten minutes.
- **Why it matters:** Failures alone are noise; a success at the end of a failure burst means a guessed password worked and the attacker is inside. This is the highest-value identity correlation in most SOCs (Windows pack Rule 1).
- **Log source & key fields:** Windows Security via EventChannel. Stock rule **60122** (Event ID 4625, failure) and **60106** (4624, success); fields `win.eventdata.targetUserName`, `win.eventdata.ipAddress`, `win.eventdata.logonType`. Correlation uses `same_field` because these are dynamic fields. SSH variant below uses static `srcip` with stock 5760/5710/5715.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing; T1078 — Valid Accounts.
- **False positives:** User mistyping then remembering; helpdesk reset tests; stale service credentials later fixed. Check whether the success source is the account's usual device/network.

```xml
<group name="local,authentication,">
  <rule id="100101" level="5">
    <if_sid>60122</if_sid>
    <field name="win.eventdata.logonType">^(3|10)$</field>
    <description>Windows remote logon failure for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <group>authentication_failed,</group>
  </rule>

  <rule id="100102" level="10" frequency="10" timeframe="300">
    <if_matched_sid>100101</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>Multiple Windows logon failures for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failures,attack,</group>
  </rule>

  <rule id="100103" level="14" timeframe="600">
    <if_sid>60106</if_sid>
    <if_matched_sid>100102</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <same_field>win.eventdata.targetUserName</same_field>
    <description>Brute-force logon succeeded: $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
    <group>authentication_success,attack,</group>
  </rule>

  <!-- SSH variant: static srcip, counts invalid-user failures too -->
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
    <description>sshd: brute-force login succeeded from $(srcip)</description>
    <mitre><id>T1110.001</id><id>T1078</id></mitre>
    <group>authentication_success,attack,</group>
  </rule>
</group>
```

Tuning: add a lower-threshold privileged-account variant (frequency 5, `targetUserName` in an admin CDB list); suppress known scanners with a level-0 child of 100101. Stock 60204/40112 overlap this space — keep both during baselining and retire duplicates deliberately.

## 2. Shadow-copy deletion (U2)

- **Detects:** A process deleting Windows volume shadow copies (`vssadmin delete shadows`, `wmic shadowcopy delete`, WMI/PowerShell equivalents).
- **Why it matters:** Shadow copies are the victim's fastest recovery path; ransomware deletes them immediately before encryption. This command, outside a backup window, is a near-certain precursor (EDR/ransomware pack Rule 1).
- **Log source & key fields:** Sysmon Event ID 1 via EventChannel; stock parent **61603**. Fields `win.eventdata.commandLine`, `win.eventdata.image`, `win.eventdata.parentImage`, `win.eventdata.user`.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup software pruning snapshots; admins reclaiming disk. Allowlist by parent image + account + maintenance window with a level-0 child.

```xml
<group name="local,ransomware,">
  <rule id="100201" level="14">
    <if_sid>61603</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy.*delete|delete-shadowcopy)</field>
    <description>Shadow-copy deletion attempt: $(win.eventdata.commandLine)</description>
    <mitre><id>T1490</id></mitre>
    <group>attack,impact,ransomware,</group>
  </rule>

  <!-- Benign slice: approved backup tooling (adjust image/account to your estate) -->
  <rule id="100202" level="0">
    <if_sid>100201</if_sid>
    <field name="win.eventdata.parentImage" type="pcre2">(?i)\\BackupAgent\.exe$</field>
    <description>Shadow-copy deletion by approved backup agent (suppressed)</description>
  </rule>
</group>
```

Tuning: sibling rules for `bcdedit /set recoveryenabled no` and `wbadmin delete catalog`. Obfuscated WMI/COM deletion evades command-line matching — pair with Rule 5 and mass-FIM-change correlation.

## 3. Outbound connection to a known-bad IP (U3)

- **Detects:** An allowed outbound firewall flow whose destination IP is on the threat-intel CDB list.
- **Why it matters:** Something inside already talked to a known-bad address — C2, malware hosting, or scanning infrastructure (firewall pack Rule 4).
- **Log source & key fields:** Firewall syslog decoded by the custom `fw-generic` decoder (below) into static `srcip`, `dstip`, `dstport`. CDB list `etc/lists/ti-bad-ips` with `address_match_key`.
- **MITRE ATT&CK:** T1071 — Application Layer Protocol (TA0011 Command and Control; refine to T1071.001 only when the feed identifies web protocols — a bare IP match does not). All four dialect packs map U3 to T1071.
- **False positives:** Stale TI (reassigned addresses), CDN/shared-hosting entries, your own red-team ranges. Controls: whole-list rebuilds with expiry, provenance values, `not_match_key` allowlist.

```xml
<!-- /var/ossec/etc/decoders/local_decoder.xml -->
<decoder name="fw-generic">
  <program_name>firewall</program_name>
  <prematch>^ALLOW |^DENY </prematch>
  <regex>src=(\S+) dst=(\S+) dport=(\d+) proto=(\S+) bytes=(\d+)</regex>
  <order>srcip, dstip, dstport, protocol, extra_data</order>
</decoder>
```

```text
# /var/ossec/etc/lists/ti-bad-ips  (register: <list>etc/lists/ti-bad-ips</list> in <ruleset>)
203.0.113.66:c2-feed-2026-12
198.51.100.:scanner-net
192.0.2.44:malware-hosting
```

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
    <mitre><id>T1071</id></mitre>
    <group>attack,threat_intel,</group>
  </rule>
</group>
```

Tuning: split severity by list value (`match_key_value` + `check_value`). After every list update, restart/reload the manager (verify current) and prove the list live with a must-match logtest line.

## 4. Password spraying across many accounts

- **Detects:** Repeated logon failures from one source address where the targeted username keeps changing — one password tried against many accounts.
- **Why it matters:** Spraying stays under per-account lockout thresholds; per-account rules (Rule 1) miss it entirely (Windows pack Rule 2).
- **Log source & key fields:** Windows Security 4625 (stock 60122); `win.eventdata.ipAddress`, `win.eventdata.targetUserName`.
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** Vulnerability scanners, asset-discovery tools, NAT/VPN egress aggregating many users. Allowlist scanner sources; exclude shared egress or raise its threshold.

```xml
<group name="local,authentication,">
  <rule id="100121" level="10" frequency="10" timeframe="600">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <different_field>win.eventdata.targetUserName</different_field>
    <description>Possible password spraying from $(win.eventdata.ipAddress): failures across many accounts</description>
    <mitre><id>T1110.003</id></mitre>
    <group>authentication_failures,attack,</group>
  </rule>
</group>
```

Honest fit note: Wazuh has no distinct-count. `different_field` requires the username to differ from previous matches, which approximates spraying but can under/over-count interleaved patterns. Confirm `different_field` semantics in logtest on your version, and run the stronger version as a scheduled indexer aggregation (distinct `targetUserName` per `ipAddress` over 30 min).

## 5. LSASS process access (credential dumping)

- **Detects:** A process opening LSASS with memory-read access rights — the step every credential-dumping tool must take.
- **Why it matters:** LSASS holds hashes, tickets and plaintext-equivalent credentials; reading it is the most reliable early warning of credential theft (Windows pack Rule 7).
- **Log source & key fields:** Sysmon Event ID 10 (ProcessAccess); stock parent **61612**. Fields `win.eventdata.targetImage`, `win.eventdata.grantedAccess`, `win.eventdata.sourceImage`.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** AV/EDR agents and credential managers read LSASS legitimately. Allowlist by signed image path (level-0 child below); check for a stock LSASS rule in your ruleset first (verify current) and prefer extending it.

```xml
<group name="local,credential_access,">
  <rule id="100211" level="12">
    <if_sid>61612</if_sid>
    <field name="win.eventdata.targetImage" type="pcre2">(?i)\\lsass\.exe$</field>
    <field name="win.eventdata.grantedAccess" type="pcre2">(?i)^0x(1010|1410|1438|143a|147a|1f1fff|1fffff)$</field>
    <description>LSASS accessed with credential-read rights by $(win.eventdata.sourceImage)</description>
    <mitre><id>T1003.001</id></mitre>
    <group>attack,credential_access,</group>
  </rule>

  <!-- Benign slice: known security product (replace with your EDR path) -->
  <rule id="100212" level="0">
    <if_sid>100211</if_sid>
    <field name="win.eventdata.sourceImage" type="pcre2">(?i)\\YourEDR\\edr-agent\.exe$</field>
    <description>LSASS access by approved EDR agent (suppressed)</description>
  </rule>
</group>
```

Tuning: granted-access masks vary by tool and Windows build — baseline the masks your EDR uses, and consider a second rule for any LSASS access by script hosts (`powershell.exe`, `wscript.exe`) regardless of mask.

## 6. Security audit log cleared

- **Detects:** The Windows Security event log being cleared (Event ID 1102).
- **Why it matters:** Almost no legitimate reason exists; during an incident it is deliberate evidence destruction (Windows pack Rule 12). The 1102 event itself survives in forwarded copies — one more reason to forward in real time.
- **Log source & key fields:** Windows Security EventChannel; `win.system.eventID`, `win.eventdata.subjectUserName`. Stock rule **60117** already detects 1102 (level 9, under 60100), so the custom rule hangs *under* 60117 and raises it — anchoring on base rule 60000 instead would be shadowed by the stock Security-channel tree (60001 → 60100 → 60117 is evaluated first).
- **MITRE ATT&CK:** T1685.005 — Disable or Modify Tools: Clear Windows Event Logs.
- **False positives:** Rare admin troubleshooting. Treat every occurrence as high severity and confirm with the admin.

```xml
<group name="local,defense_impairment,">
  <rule id="100221" level="12">
    <if_sid>60117</if_sid>
    <description>Windows Security audit log cleared by $(win.eventdata.subjectUserName)</description>
    <mitre><id>T1685.005</id></mitre>
    <group>attack,defense_impairment,</group>
  </rule>

  <!-- Companion: audit policy weakened (4719), stock parent 60112 -->
  <rule id="100222" level="10">
    <if_sid>60112</if_sid>
    <description>Windows audit policy changed by $(win.eventdata.subjectUserName)</description>
    <mitre><id>T1685.001</id></mitre>
    <group>attack,defense_impairment,</group>
  </rule>
</group>
```

Tuning: clearing (100221) after a policy weakening (100222) is a two-step anti-forensics pattern — correlate the pair in your case tool. Linux equivalent: auditd `DAEMON_END`/service-stop rules (Linux pack Rule 12).

## 7. Member added to a privileged group

- **Detects:** An account being added to Administrators, Domain Admins or Enterprise Admins (Event IDs 4732/4728/4756).
- **Why it matters:** Group addition is what makes a backdoor account dangerous; it converts a foothold into durable privilege (Windows pack Rule 10).
- **Log source & key fields:** Windows Security EventChannel; `win.system.eventID`, `win.eventdata.targetUserName` (the group), `win.eventdata.memberName` (the added account — field spelling varies by Windows version, verify current), `win.eventdata.subjectUserName`. Stock parents already split the three event IDs — **60141** (4728 global groups), **60144** (4732 local groups), **60151** (4756 universal groups), all under 60113 — so one custom child hangs under each; a single child of 60000 or 60113 would be shadowed by whichever stock child matches first.
- **MITRE ATT&CK:** T1098.007 — Account Manipulation: Additional Local or Domain Groups (add T1136.001 in triage if the account was also newly created).
- **False positives:** Legitimate onboarding and IT administration. Correlate with change tickets; alert hardest on additions by non-IT subjects or outside change windows.

```xml
<group name="local,privilege,">
  <rule id="100231" level="12">
    <if_sid>60141</if_sid>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)^(domain admins|enterprise admins|schema admins)$</field>
    <description>Member added to privileged group $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)</description>
    <mitre><id>T1098.007</id></mitre>
    <group>attack,privilege_escalation,</group>
  </rule>

  <rule id="100232" level="12">
    <if_sid>60144</if_sid>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)^administrators$</field>
    <description>Member added to privileged group $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)</description>
    <mitre><id>T1098.007</id></mitre>
    <group>attack,privilege_escalation,</group>
  </rule>

  <rule id="100233" level="12">
    <if_sid>60151</if_sid>
    <field name="win.eventdata.targetUserName" type="pcre2">(?i)^(enterprise admins|schema admins)$</field>
    <description>Member added to privileged group $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)</description>
    <mitre><id>T1098.007</id></mitre>
    <group>attack,privilege_escalation,</group>
  </rule>
</group>
```

Tuning: extend the group regex with your privileged groups (schema admins, backup operators if treated as privileged); add a companion rule for 4720 (account created) and correlate creation→addition in the case tool.

## 8. DNS tunnelling indicators

- **Detects:** DNS queries with very long subdomain labels, repeated at volume from one process — the shape of data encoded into DNS lookups.
- **Why it matters:** DNS is allowed almost everywhere and rarely inspected; tunnelling turns it into an exfiltration and C2 channel (firewall pack Rule 9).
- **Log source & key fields:** Sysmon Event ID 22 (DNS query); stock parent **61650** (EIDs 16–26 map to 61644–61654 in order — verify current). Fields `win.eventdata.queryName`, `win.eventdata.image`. Resolver/DNS-server logs work too with a decoder.
- **MITRE ATT&CK:** T1071.004 — Application Layer Protocol: DNS; T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol.
- **False positives:** CDNs, anti-spam/DNSBL lookups, OCSP and telemetry domains use long labels. Allowlist known-good suffixes; baseline per-process.

```xml
<group name="local,exfiltration,">
  <rule id="100241" level="3">
    <if_sid>61650</if_sid>
    <field name="win.eventdata.queryName" type="pcre2">^[a-z0-9-]{40,}\.</field>
    <description>DNS query with long subdomain label: $(win.eventdata.queryName)</description>
    <group>dns,</group>
  </rule>

  <rule id="100242" level="10" frequency="20" timeframe="300">
    <if_matched_sid>100241</if_matched_sid>
    <same_field>win.eventdata.image</same_field>
    <description>Possible DNS tunnelling: repeated long-label queries by $(win.eventdata.image)</description>
    <mitre><id>T1071.004</id><id>T1048.003</id></mitre>
    <group>attack,exfiltration,</group>
  </rule>
</group>
```

Honest fit note: label length + volume is a blunt proxy. Real tunnelling detection needs entropy, query-type mix (TXT/NULL), unique-subdomain counts and response sizes — none expressible in Wazuh rules. Treat 100242 as a tripwire and hunt properly in the indexer (aggregate `queryName` length/uniqueness per agent and parent domain).

## 9. Large outbound data transfer (possible exfiltration)

- **Detects:** A single allowed outbound flow carrying ≥1 MB (7+ digit byte count) to an external destination.
- **Why it matters:** Bulk egress to an unknown destination is the exfiltration moment itself (firewall pack Rule 5).
- **Log source & key fields:** Firewall syslog via the U3 `fw-generic` decoder; byte count lands in `extra_data` in this pack's decoder. Sysmon EID 3 has no byte counts — network telemetry is mandatory.
- **MITRE ATT&CK:** T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol; T1041 — Exfiltration Over C2 Channel.
- **False positives:** Backups, software updates, cloud sync, media uploads. Allowlist backup destinations and update CDNs; baseline per-source egress.

```xml
<group name="local,exfiltration,">
  <rule id="100251" level="10">
    <if_sid>100301</if_sid>
    <field name="extra_data" type="pcre2">^[0-9]{7,}$</field>
    <description>Large outbound transfer: $(extra_data) bytes from $(srcip) to $(dstip)</description>
    <mitre><id>T1048.003</id></mitre>
    <group>attack,exfiltration,</group>
  </rule>
</group>
```

Honest fit note: regex cannot compare numbers — `^[0-9]{7,}$` is a digit-count proxy for ≥1,000,000, and per-flow thresholds miss slow-drip exfiltration entirely. The real detection is an indexer aggregation (sum bytes by `srcip`/`agent.name` over 1h/24h vs baseline) run as a scheduled search; this rule is the tripwire for the crude case. If your decoder names the byte field differently, adjust the `field` name (a dedicated `bytes` dynamic field is cleaner than `extra_data`).

## 10. SSH authorized_keys modified (FIM showcase)

- **Detects:** Creation or modification of any `~/.ssh/authorized_keys` file, with who-data naming the user and process responsible.
- **Why it matters:** An attacker-added key is passwordless, persistent SSH access that survives password changes — among the quietest persistence methods on Linux (Linux pack Rule 6).
- **Log source & key fields:** Wazuh FIM (syscheck) with `whodata="yes"` on `.ssh` directories (auditd-backed). Fields `syscheck.path`, `syscheck.event`, `syscheck.audit.user`, `syscheck.audit.process.name` (verify current field spellings in your alerts). Anchored on the `syscheck` group to survive stock SID drift (550s family, verify current).
- **MITRE ATT&CK:** T1098.004 — Account Manipulation: SSH Authorized Keys.
- **False positives:** Legitimate key rotation by admins/automation. Alert on interactive writes and on processes that are not the approved key-management tooling.

Agent configuration (centralised `agent.conf` for Linux groups):

```xml
<syscheck>
  <directories check_all="yes" whodata="yes" report_changes="yes">/root/.ssh,/home</directories>
  <ignore type="sregex">\.swp$|~$</ignore>
</syscheck>
```

```xml
<group name="local,persistence,">
  <rule id="100261" level="12">
    <if_group>syscheck</if_group>
    <field name="syscheck.path" type="pcre2">/\.ssh/authorized_keys$</field>
    <description>SSH authorized_keys modified: $(syscheck.path) by $(syscheck.audit.user)</description>
    <mitre><id>T1098.004</id></mitre>
    <group>attack,persistence,</group>
  </rule>
</group>
```

Tuning: scope `report_changes` diffs to `authorized_keys` specifically (the diff shows *which* key was added — the single most useful triage fact); suppress your configuration-management writer by process name via a level-0 child. This rule replaces MFA fatigue in the Wazuh dialect: IdP push telemetry needs a SaaS integration Wazuh does not natively provide, while FIM who-data is native, testable, and high-fidelity.

## Implementing these rules

Install order matters: decoders first (`local_decoder.xml`), then the CDB list file + `ossec.conf` registration + manager restart, then rules (`local_rules.xml`). Validate with `wazuh-logtest` using [`tests/wazuh/`](../tests/wazuh/README.md) — single-line fixtures for Rules 2, 3, 5–10 patterns, sequenced fixtures for the correlation rules (1, 4, 8). Run new rules in observe mode (paging off) for two weeks, measure false positives per rule, and only then bind active response — and only to Rules 1, 2 and 3, with allowlists and timeouts (guide §11).

Rule-ID map: 100101–100103 + 100111–100112 (U1), 100121 (spraying), 100201–100202 (U2), 100211–100212 (LSASS), 100221 (audit cleared), 100231 (privileged group), 100241–100242 (DNS), 100251 (large transfer), 100261 (authorized_keys), 100301–100302 (U3). Keep new rules in the 100000–120000 range and record every base-SID assumption beside the rule that depends on it.
