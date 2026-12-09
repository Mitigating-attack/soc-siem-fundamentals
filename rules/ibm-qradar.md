# Rule Pack — IBM QRadar (CRE + AQL)

> Part 21 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the QRadar fields and QID categories behind it, its MITRE ATT&CK mapping, and its false positives — then expressed as a **CRE rule specification** (tests, building blocks, response, offense indexing) with an **AQL equivalent** where a hunt/retro-check version is useful. These are translations of this repository's highest-value platform-neutral detections into QRadar's dialect, so you can see how a generic use case becomes building blocks and offense indexing. Read the companion guide, [IBM QRadar SIEM — Platform Guide](../guides/siem-platforms/ibm-qradar.md), for the platform concepts (DSMs, QID map, CRE, offenses, reference data, AQL) behind these rules. Rules 1–3 are the guide's worked examples U1–U3 in pack form.

How to use this pack: build the shared building blocks first (`BB:Auth:*`, `BB:Process:*`, `BB:FalsePositive:*`), create each rule with responses set to **dispatch event only** (shadow mode), and run the AQL version over 30 days of retained data to measure volume before enabling offense creation. Category and building-block names vary by DSM/content-pack version — verify names in your console and prefer category tests over raw QIDs so rules survive source changes. Every threshold is a starting point, not a magic number. Custom properties referenced (`ProcessCommandLine`, `TargetImage`, `DnsQuery`, `UrlDomain`) are defined in the guide (§4–§5); check whether your DSM already populates equivalents before creating duplicates.

> **Validation status:** Syntax-reviewed, not console-tested (verify in your environment). AQL function names (`QIDNAME`, `CATEGORYNAME`, `LOGSOURCENAME`, `REFERENCESETCONTAINS`, `UNIQUECOUNT`) follow IBM's AQL reference; verify signatures and category spellings in your QRadar version.

A note on offense indexing: each rule states its indexing field deliberately (source IP for attacker infrastructure, destination/host for asset-at-risk, username for account compromise). Indexing is the design decision that decides whether 50 firings become one offense or fifty — see guide §6.

## 1. Brute force followed by successful logon (U1)

- **Detects:** ≥10 failed logons for one username from one source IP in 10 minutes, followed by a successful logon for the same pair within 10 minutes.
- **Why it matters:** Failures alone are noise; a success ending a failure burst is a guessed password working — the highest-value identity correlation in most SOCs (Windows pack Rule 1).
- **QRadar fields & QID category:** `username`, `sourceip`, `destinationip`; authentication-failure and authentication-success low-level categories (Windows 4625/4624-class QIDs, IdP equivalents). Category tests keep the rule vendor-neutral.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** Stale saved credentials; service accounts with rotated passwords; NAT/VPN egress aggregation. Group on username+source; exclude service-account patterns in the building block.

**CRE spec**

- Building block `BB:Auth: N Failed Logons (10 in 10m)`: category = authentication failure; threshold test ≥10 events, same `sourceip` + `username`, 10m. No response.
- Rule `Auth: Brute Force Then Success` (event): sequence test — block, then authentication-success event, same source IP + username, within 10m; guard: source ∉ `BB:FalsePositive: Known Auth Noise Sources`.
- Response: offense indexed on **source IP**, severity high; add username+source to `Watchlist: Compromised Candidates` (TTL 7d).

**AQL equivalent (tuning/hunt)**

```sql
SELECT username, sourceip, COUNT(*) AS failures
FROM events
WHERE CATEGORYNAME(category) ILIKE '%auth%fail%'
GROUP BY username, sourceip
HAVING failures >= 10
ORDER BY failures DESC
LAST 24 HOURS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 2. Shadow-copy deletion (U2)

- **Detects:** Process creation whose command line deletes volume shadow copies or disables recovery (`vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set recoveryenabled no`, WMI equivalents).
- **Why it matters:** Shadow-copy deletion is a near-universal ransomware pre-encryption step (EDR/ransomware pack Rule 1); catching it buys minutes before encryption starts.
- **QRadar fields & QID category:** `username`, `destinationip` (host), custom property `ProcessCommandLine` (optimized; DSM Editor regex `CommandLine:\s*(.+?)(?:\r?\n|$)` — verify payload layout); process-creation category (Sysmon 1 / 4688-class QIDs).
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup/maintenance scripts, storage admins, some installers. Guard with named-admin and backup-host building blocks.

**CRE spec**

- Building block `BB:Process: Shadow Copy Deletion`: process-creation category AND `ProcessCommandLine` matches `(vssadmin.*delete.*shadows|wmic.*shadowcopy.*delete|bcdedit.*/set.*recoveryenabled\s+no|Win32_ShadowCopy.*Delete)` (case-insensitive); guard: username ∉ `BB:FalsePositive: Backup Admins`, host not a backup server.
- Rule `Ransomware: Shadow Copy Deletion` (event): test = block matches.
- Response: offense indexed on **destination IP (host)**, severity critical; add host to `Watchlist: Ransomware Suspects` (TTL 7d); notify; SOAR escalation.

**AQL equivalent (retro-hunt H8)**

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, username, destinationip, ProcessCommandLine
FROM events
WHERE ProcessCommandLine ILIKE '%vssadmin%' OR ProcessCommandLine ILIKE '%shadowcopy%'
ORDER BY starttime DESC
LAST 30 DAYS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 3. Outbound connection to a known-bad IP (U3)

- **Detects:** An internal host communicating with a destination IP present in the TI reference set `TI: Malicious IPs`.
- **Why it matters:** Egress to known C2/malicious infrastructure is confirmed adversary contact until proven otherwise (firewall/network pack Rule 4); it also scopes every other detection on that host.
- **QRadar fields & QID category:** `sourceip`, `destinationip`, `destinationport`, `flowdirection`; flow records and firewall/proxy event categories. Reference-data test on `destinationip`.
- **MITRE ATT&CK:** T1071 — Application Layer Protocol (C2 over common ports); tactic TA0011 — Command and Control.
- **False positives:** Shared-hosting/CDN IPs on intel lists, sinkholes, stale entries, research traffic. TTL discipline and feed tiering are the fixes.

**CRE spec**

- Reference set `TI: Malicious IPs`: IP set, per-feed TTL (e.g. 30d curated), populated via Threat Intelligence app/STIX-TAXII or TIP API (verify current app status).
- Rule `TI: Connection to Known-Bad IP` (common): destination ∈ `TI: Malicious IPs`; destination not local (network hierarchy); source ∉ `BB:FalsePositive: TI Research Hosts`.
- Response: offense indexed on **source IP (internal host)**, severity high; add source to `Watchlist: TI Contact` (TTL 24h).

**AQL equivalent**

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS flows
FROM flows
WHERE REFERENCESETCONTAINS('TI: Malicious IPs', destinationip)
  AND flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
ORDER BY flows DESC
LAST 7 DAYS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 4. Password spraying across many accounts

- **Detects:** One source IP failing logons against ≥10 distinct usernames in 30 minutes, with few failures per account.
- **Why it matters:** Spraying stays under per-account lockouts; only the distinct-user count per source reveals it. Rule 1 (per-user) is blind to it by design.
- **QRadar fields & QID category:** `sourceip`, `username` (distinct-counted); authentication-failure category.
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** NAT/VPN egress aggregating legitimate users; shared jump hosts. Exclude known egress from the *offense response*; require accounts that don't normally share that egress.

**CRE spec**

- Building block `BB:Auth: Spray Source (10 users/30m)`: authentication-failure category; stateful test — ≥10 **distinct** `username` values with same `sourceip` in 30m (verify distinct-count test availability/wording in your Rule Wizard; otherwise approximate with threshold ≥20 failures + AQL confirmation).
- Rule `Auth: Password Spraying` (event): test = block matches; guard: source ∉ `BB:FalsePositive: Shared Egress`.
- Response: offense indexed on **source IP**, severity high. Variant worth adding: spray-then-success — sequence test adding any authentication success from the same source within 1h; that variant pages.

**AQL equivalent**

```sql
SELECT sourceip, UNIQUECOUNT(username) AS users, COUNT(*) AS failures
FROM events
WHERE CATEGORYNAME(category) ILIKE '%auth%fail%'
GROUP BY sourceip
HAVING users >= 10
ORDER BY users DESC
LAST 24 HOURS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 5. MFA fatigue (push-bombing)

- **Detects:** ≥5 MFA push/approval requests (or MFA failures/denials) for one user in 15 minutes, especially followed by an approval the user didn't initiate from a known device.
- **Why it matters:** Attackers with a stolen password spam push approvals until the user taps approve; the burst-then-approve shape is the tell (Entra ID pack).
- **QRadar fields & QID category:** `username`, `sourceip`; IdP DSM categories for MFA challenge/denial/approval events (Entra ID/Okta-class QIDs — verify your DSM's MFA category mapping; some IdPs log pushes only in sign-in logs).
- **MITRE ATT&CK:** T1621 — Multi-Factor Authentication Request Generation.
- **False positives:** Users legitimately retrying (new phone, flaky authenticator), helpdesk-assisted enrolment. Guard with device-compliance context where the DSM exposes it.

**CRE spec**

- Building block `BB:Auth: MFA Push Burst (5 in 15m)`: MFA challenge/denial category; threshold ≥5, same `username`, 15m.
- Rule `Auth: MFA Fatigue Then Approval` (event): sequence — block, then MFA approval/success for same username within 15m; guard: approval source/device ∉ user's known devices (reference map of sets `User: Known Devices` where maintained).
- Response: offense indexed on **username** (the account is the story across devices), severity high; notify user via SOAR for out-of-band confirmation.

**AQL equivalent**

```sql
SELECT username, COUNT(*) AS mfa_events, UNIQUECOUNT(sourceip) AS sources
FROM events
WHERE CATEGORYNAME(category) ILIKE '%mfa%' OR QIDNAME(qid) ILIKE '%multi-factor%'
GROUP BY username
HAVING mfa_events >= 5
ORDER BY mfa_events DESC
LAST 24 HOURS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 6. LSASS credential access

- **Detects:** A process opening/accessing `lsass.exe` with credential-dumping access masks (Sysmon 10 ProcessAccess targeting LSASS), or known dumping tooling in the command line (`mimikatz`, `sekurlsa`, `comsvcs.dll MiniDump`, `procdump -ma lsass`).
- **Why it matters:** LSASS access is the credential-theft step between initial access and lateral movement; in the Night Shift scenario it converts a suspicious logon into a confirmed intrusion.
- **QRadar fields & QID category:** `username`, `destinationip`, custom properties `TargetImage` and `ProcessCommandLine` (optimized); Sysmon process-access/process-creation categories.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** EDR/AV agents legitimately inspecting LSASS, backup agents, some SSO components. Guard by source-image allowlist building block (`BB:FalsePositive: Security Tooling Images`) maintained with your EDR vendor's process list.

**CRE spec**

- Building block `BB:Process: LSASS Access`: (Sysmon 10-class AND `TargetImage` ILIKE '%lsass.exe%') OR `ProcessCommandLine` matches `(mimikatz|sekurlsa|comsvcs.*minidump|procdump.*lsass)`; guard: source image ∉ `BB:FalsePositive: Security Tooling Images`.
- Rule `Credential Access: LSASS` (event): test = block matches.
- Response: offense indexed on **destination IP (host)**, severity critical; chain-friendly: same host index as Rule 2 so ransomware sequence reads as one incident; SOAR escalation.

**AQL equivalent**

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, username, destinationip, ProcessCommandLine
FROM events
WHERE TargetImage ILIKE '%lsass.exe%'
   OR ProcessCommandLine ILIKE '%sekurlsa%'
ORDER BY starttime DESC
LAST 7 DAYS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 7. Audit log cleared

- **Detects:** Windows Security log cleared (1102), audit-policy change (4719), or Sysmon/service log tampering events; Linux equivalents (`auditd` stop, journal vacuum) where DSMs expose them.
- **Why it matters:** Log clearing is anti-forensics performed *because* something worth hiding already happened; treat as high severity even standing alone, and hunt backwards from it.
- **QRadar fields & QID category:** `username`, `destinationip`; audit/log-management categories (1102/4719-class QIDs — verify DSM mapping).
- **MITRE ATT&CK:** T1685.005 — Disable or Modify Tools: Clear Windows Event Logs; T1685.001 — Disable or Modify Windows Event Log (the 4719 audit-policy-change half of this rule).
- **False positives:** Legitimate log maintenance, log-rollover misconfigurations, image/sysprep processes. Guard with change-window hosts and named admin accounts.

**CRE spec**

- Rule `Defense Impairment: Audit Log Cleared` (event): QID/category = log-cleared OR audit-policy-change; guard: username ∉ `BB:FalsePositive: Log Admins` during approved windows (reference set with TTL for change windows).
- Response: offense indexed on **destination IP (host)**, severity high; dispatch a hunt task: AQL below over the host's prior 24h attached via SOAR.

**AQL equivalent**

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, QIDNAME(qid) AS ev, username, destinationip
FROM events
WHERE QIDNAME(qid) ILIKE '%log%clear%' OR QIDNAME(qid) ILIKE '%audit%policy%'
ORDER BY starttime DESC
LAST 7 DAYS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 8. Privileged group membership added

- **Detects:** A user added to a privileged group (Domain Admins, Enterprise Admins, local Administrators, sudoers-equivalents): Windows 4728/4732/4756-class events, IdP role-assignment events.
- **Why it matters:** Privilege escalation via group membership is persistence and escalation in one action; every addition should be explainable by a change ticket.
- **QRadar fields & QID category:** `username` (actor), custom property `TargetAccount`/`GroupName` where DSM exposes member/group fields (verify; otherwise extract via DSM Editor); account-management categories.
- **MITRE ATT&CK:** T1098.007 — Account Manipulation: Additional Local or Domain Groups.
- **False positives:** Legitimate admin provisioning, IAM automation, helpdesk workflows. Guard with approved-actor building block and reconcile against change records in SOAR rather than suppressing outright.

**CRE spec**

- Building block `BB:Identity: Privileged Group Add`: account-management category AND `GroupName` in reference set `Privileged Groups` (Domain Admins, Enterprise Admins, Schema Admins, Administrators…).
- Rule `Privilege Escalation: Privileged Group Add` (event): test = block matches; guard: actor ∉ `BB:FalsePositive: IAM Automation` (still dispatch event for audit).
- Response: offense indexed on **username (actor)** — one actor adding many members is one story — severity high; SOAR case with change-ticket lookup.

**AQL equivalent**

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS t, username, TargetAccount, GroupName
FROM events
WHERE REFERENCESETCONTAINS('Privileged Groups', GroupName)
ORDER BY starttime DESC
LAST 30 DAYS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 9. DNS tunnelling indicators

- **Detects:** A host issuing high volumes of long, high-entropy subdomain queries to one parent domain (data encoded in queries/responses), or TXT/NULL-heavy query patterns.
- **Why it matters:** DNS is allowed egress almost everywhere; tunnelling turns it into C2/exfiltration that bypasses proxy controls (firewall/network pack).
- **QRadar fields & QID category:** `sourceip`, custom properties `DnsQuery`, `DnsQueryType` (from DNS/proxy DSMs or QNI-enriched flows — verify availability); DNS event categories. Length/entropy tests need AQL-side computation in most deployments — this rule is hunt-led.
- **MITRE ATT&CK:** T1071.004 — Application Layer Protocol: DNS.
- **False positives:** CDNs and security products with long hostnames, OCSP/telemetry beacons, DNS-over-HTTPS bypassing your resolver logs entirely (a coverage gap, not an FP). Guard with a CDN/telemetry domain reference set.

**CRE spec**

- Building block `BB:Network: Long DNS Query`: DNS category AND `DnsQuery` length ≥ 50 (custom-property/regex test — verify test support; otherwise threshold on query count per host+parent-domain via scheduled AQL → reference set → rule).
- Rule `C2: Possible DNS Tunnelling` (event/flow): threshold — ≥100 long queries, same `sourceip` + parent domain, 1h; guard: parent domain ∉ `BB:FalsePositive: CDN Telemetry Domains`.
- Response: offense indexed on **source IP (internal host)**, severity medium-high (tunnelling candidates need analyst confirmation; magnitude rises if the host is in `Watchlist: TI Contact`).

**AQL equivalent (primary hunt)**

```sql
SELECT sourceip, DnsQuery, COUNT(*) AS queries
FROM events
WHERE CATEGORYNAME(category) ILIKE '%dns%'
  AND STRLEN(DnsQuery) >= 50
GROUP BY sourceip, DnsQuery
HAVING queries >= 20
ORDER BY queries DESC
LAST 24 HOURS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

## 10. Large outbound data transfer

- **Detects:** An internal host sending an unusually large volume to a single external destination (flow `sourcebytes` aggregate), or many medium transfers summing past a daily threshold.
- **Why it matters:** Exfiltration over allowed channels (HTTPS, cloud storage) shows up as volume anomalies before content inspection catches anything (firewall/network pack).
- **QRadar fields & QID category:** flows — `sourceip`, `destinationip`, `destinationport`, `sourcebytes`, `flowdirection`; QNI application fields where available to separate sanctioned SaaS backup from unknown endpoints.
- **MITRE ATT&CK:** T1048 — Exfiltration Over Alternative Protocol (T1048.003 / T1567 variants by channel — pin per your data).
- **False positives:** Backups to cloud storage, software distribution, media uploads, replication. Guard with sanctioned-destination reference set (`Sanctioned Egress: Backup/SaaS`) and per-host baselines; volume alone never pages without context.

**CRE spec**

- Rule `Exfiltration: Large Outbound Transfer` (flow): flow test — `flowdirection = L2R`, destination not local, destination ∉ `Sanctioned Egress: Backup/SaaS`; threshold/stateful test on summed bytes per source+destination where supported (verify current flow-rule aggregation tests; otherwise implement as scheduled AQL → reference set `Watchlist: Large Egress` → common rule).
- Response: offense indexed on **source IP (internal host)**, severity medium; escalate to high via offense rule if host ∈ `Watchlist: TI Contact` or `Watchlist: Ransomware Suspects`.

**AQL equivalent (primary hunt)**

```sql
SELECT sourceip, destinationip, SUM(sourcebytes) AS bytes_out, COUNT(*) AS flows
FROM flows
WHERE flowdirection = 'L2R'
  AND NOT REFERENCESETCONTAINS('Sanctioned Egress: Backup/SaaS', destinationip)
GROUP BY sourceip, destinationip
HAVING bytes_out > 100000000
ORDER BY bytes_out DESC
LIMIT 20
LAST 24 HOURS
```

*Validation: Syntax-reviewed, not console-tested (verify in your environment).*

---

**Not a good fit here:** impossible travel (SecOps pack Rule 3) is awkward in QRadar without geo-enrichment discipline — QRadar can do it with reference-map country lookups per source IP plus sequence tests, but the data plumbing (VPN egress allowlists, GeoIP freshness) dominates the detection logic; build it in the IdP/UEBA layer and ingest the verdict as an event instead. Everything else in the SecOps 14 translates; the four rules above beyond U1–U3 plus Rules 4–10 here cover the section's shared set.

**Same detections, other dialects:** [Google SecOps](google-secops.md) · [FortiSIEM](fortisiem.md) · [Wazuh](wazuh.md). Platform concepts: [IBM QRadar guide](../guides/siem-platforms/ibm-qradar.md).
