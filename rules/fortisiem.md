# Rule Pack — FortiSIEM

> Part 19 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the FortiSIEM fields and `eventType`s behind it, its MITRE ATT&CK mapping, and its false positives — and each is expressed as a **subpattern specification** you can build directly in FortiSIEM's rule editor (Analytics > Rules): filter + aggregation + group-by + time window per subpattern, combined with AND / FOLLOWED_BY / NOT. These are translations of this repository's highest-value platform-neutral detections into FortiSIEM's detection model, so you can see exactly how a generic use case becomes a subpattern rule. Read the companion guide, [FortiSIEM Platform Guide](../guides/siem-platforms/fortisiem.md), for the platform concepts (CMDB, parsers, incidents, watch lists) behind these rules.

How to use this pack: build each rule in the rule editor, run **rule test** against recent events first, then let it run in shadow (incident created, notifications off) for a week while you tune thresholds and exceptions against *your* data before enabling paging. `eventType` strings below follow the vendor-channel-ID pattern (for example `Win-Security-4625`); confirm the exact strings and attribute names in your tenant under **Admin > Device Support > Event Types** and the Event Data Model — parser content updates can rename or split event types. Where a rule says "logon-failure group", use FortiSIEM's event-type group for authentication failures so the rule stays vendor-neutral across Windows, VPN and IdP sources. Every threshold is a starting point, not a magic number.

> **Validation status:** Syntax-reviewed, not console-tested. Subpattern specifications were checked against FortiSIEM 7.6.x documentation semantics (docs.fortinet.com, verified 2026-12); no rule in this pack was executed on a live FortiSIEM. Build each rule, run rule test with sample events, and shadow it before enabling notifications (verify current eventType strings, attribute names and minimum rule intervals in your version).

A note on severity: single-event, high-confidence rules (5–8) are Critical/High and page. Threshold rules (1–4) page only in their "followed by success/approval" shape; the burst alone is a contributor. Volume rules (9–10) start as High/Medium investigations and earn paging status only after baselining. FortiSIEM can escalate severity by CMDB criticality of the target — use that instead of duplicating rules per asset tier.

## 1. Brute force followed by successful logon (U1)

- **Detects:** Ten or more failed logons for one user from one source IP within 10 minutes, followed by a successful logon for the same user from the same source.
- **Why it matters:** Failed logons alone are noise; a success at the end of a failure burst is the signature of a guessed password finally working. This is the highest-value identity correlation in most SOCs (Windows pack Rule 1; guide §5 U1 and §12).
- **FortiSIEM fields & eventType:** `eventType` in logon-failure group (`Win-Security-4625` for Windows) and logon-success group (`Win-Security-4624`); attributes `user`, `srcIpAddr`, `hostName`, logon type. Analytics time is `phRecvTime` — ensure Collector NTP is healthy or the 10-minute window smears.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** Stale saved credentials on a second device; service accounts with an expired password retrying; shared NAT/VPN egress (limited by the user group-by key). Exclude known service accounts by exception or raise their threshold, and check logon type before escalating.

**Subpattern spec:**

- **A (failure burst):** filter `eventType IN (logon-failure group)`; group by `user`, `srcIpAddr`; aggregate `COUNT(matched events) >= 10`; window 10m.
- **B (success):** filter `eventType IN (logon-success group)`; group by `user`, `srcIpAddr`; aggregate `COUNT >= 1`.
- **Relationship:** A `FOLLOWED_BY` B on shared keys (`user`, `srcIpAddr`), within 10m.
- **Incident:** High; copy `user`, `srcIpAddr`, `hostName`; clear manually (no auto-clear for security identity rules).

> **Variant worth adding:** distributed guessing — same shape with group-by `user` only and threshold 25 across any sources in 30m. It catches botnet password guessing that the per-source key splits into sub-threshold buckets.

## 2. Shadow-copy deletion (U2)

- **Detects:** A process invoking shadow-copy deletion (`vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit recoveryenabled no`, or equivalents) on any host.
- **Why it matters:** Ransomware deletes shadow copies first so victims cannot roll back files for free. The action has almost no legitimate everyday use and fires minutes before encryption (EDR pack Rule 1).
- **FortiSIEM fields & eventType:** `eventType` in process-creation group (Windows 4688 or Sysmon 1 as parsed in your estate — verify current strings); command-line attribute (confirm your parser populates it; 4688 requires command-line auditing, Sysmon 1 carries it natively), process name, parent process, `user`, `hostName`.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup software rotating snapshots. Allowlist by signed parent process + service account + CMDB host role — never by command string alone, because the same command from an interactive shell is the attack.

**Subpattern spec:**

- **A (single-event):** filter `eventType IN (process-creation group)` AND command-line regex (case-insensitive) `(vssadmin(\.exe)?\s+delete\s+shadows|vssadmin(\.exe)?\s+resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+delete|win32_shadowcopy.*(delete|remove-ciminstance)|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup|backup)|bcdedit(\.exe)?.*recoveryenabled\s+no)`; group by `hostName`, `user`; aggregate `COUNT >= 1`; window 5m.
- **Relationship:** single subpattern.
- **Incident:** Critical; copy host, user, process and full command line; pair with host-isolation response (guide §11); no auto-clear.

## 3. Threat-intelligence IP match (U3)

- **Detects:** An internal host connecting to a destination IP present in a threat-intelligence watch list (FortiGuard IOC service and/or custom STIX/TAXII/CSV feeds).
- **Why it matters:** A TI match connects your telemetry to a known campaign. With long retention, the same watch list retrohunts history when new indicators publish — answering "were we hit before we knew?" (Firewall pack Rule 4).
- **FortiSIEM fields & eventType:** `eventType` in network-connection / firewall-allow group, or traffic-flow events (`phEventCategory = 4`); attributes `destIpAddr`, `destPort`, source host/IP; watch list `TI-Malware-IPs` (your name) populated from FortiGuard IOC and custom feeds.
- **MITRE ATT&CK:** T1071 — Application Layer Protocol (C2 indicator contact); map the specific technique from feed context where provided.
- **False positives:** Stale indicators, re-registered domains, shared CDN/cloud IPs. Filter by feed confidence, expire indicators (30–90 days for IPs), and treat a match as a priority lead — not automatic proof of compromise.

**Subpattern spec:**

- **A:** filter `eventType IN (network-connection group)` AND `destIpAddr IN watch list TI-Malware-IPs`; group by source host, `destIpAddr`; aggregate `COUNT >= 1`; window 5m.
- **Relationship:** single subpattern. Add variant B: distinct internal hosts per `destIpAddr >= 5` in 1h at lower severity (many hosts usually means feed error or shared infrastructure).
- **Incident:** High (Critical on CMDB-critical hosts); copy host, destination IP/port, and feed source/confidence where carried.

## 4. Password spraying across many accounts

- **Detects:** One source IP failing logons against many distinct user accounts (10+ distinct users, 20+ failures) within 30 minutes, with few failures per account.
- **Why it matters:** Spraying tries one or two common passwords against every account, staying under per-account lockout thresholds. Per-user brute-force rules (Rule 1) miss it; only the distinct-user count from one source reveals it (Windows pack Rule 2).
- **FortiSIEM fields & eventType:** `eventType` in logon-failure group; `srcIpAddr` as group-by; distinct count over `user`.
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** NAT gateways and VPN egress aggregating many legitimate users behind one IP. Exclude known egress IPs by exception, and require the sprayed accounts to span users who do not normally share that egress.

**Subpattern spec:**

- **A:** filter `eventType IN (logon-failure group)`; group by `srcIpAddr`; aggregates `COUNT(DISTINCT user) >= 10` AND `COUNT(matched events) >= 20`; window 30m.
- **Relationship:** single subpattern. **Paging variant:** A `FOLLOWED_BY` B (any logon success from the same `srcIpAddr` within 1h) — that shape pages; spraying alone is a High investigation.
- **Incident:** High; copy `srcIpAddr` and the distinct-user count.

## 5. MFA fatigue (push bombing)

- **Detects:** Repeated MFA push notifications denied or ignored for one user (5+ in 10 minutes), especially when followed by an approval.
- **Why it matters:** Attackers with a stolen password spam push approvals until a tired user taps "approve." The denial burst is visible in identity logs before the approval lands (Entra ID pack).
- **FortiSIEM fields & eventType:** IdP sign-in/MFA eventTypes from your Entra ID / Okta / Duo (or equivalent) parser — map your provider's MFA result into the filter (MFA denied vs approved); attributes `user`, `srcIpAddr`. Exact eventTypes vary by IdP parser (verify current).
- **MITRE ATT&CK:** T1621 — Multi-Factor Authentication Request Generation.
- **False positives:** A phone repeatedly re-prompting due to a broken authenticator app. Denials alone warrant a user check-in; denials followed by approval is the paging shape.

**Subpattern spec:**

- **A (denial burst):** filter MFA-result = denied/ignored (your IdP eventType/attribute); group by `user`; aggregate `COUNT >= 5`; window 10m.
- **B (approval):** filter MFA-result = approved/success; group by `user`; aggregate `COUNT >= 1`.
- **Relationship:** A `FOLLOWED_BY` B within 10m.
- **Incident:** High (Critical if the approval's source IP is external and new for the user — add as a filter variant); copy `user`, `srcIpAddr`.

## 6. LSASS memory access

- **Detects:** A process opening LSASS memory with read access — the step every credential-dumping tool must take (Sysmon Event ID 10, or your EDR's process-access event).
- **Why it matters:** LSASS holds reusable credentials and tickets; dumping it enables lateral movement across the estate (Windows pack Rule 7, `SOC-WIN-007`).
- **FortiSIEM fields & eventType:** `eventType` for process-access (Sysmon 10 as parsed — verify current string) or EDR equivalent; target process = `lsass.exe`; source process name/path, `user`, `hostName`. Requires Sysmon or EDR telemetry via agent/Collector.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** Antivirus/EDR agents and some SSO components legitimately access LSASS. Allowlist by signed image path/publisher via exception, and re-check after vendor updates.

**Subpattern spec:**

- **A:** filter `eventType IN (process-access group)` AND target process matches `lsass.exe` AND source process NOT IN allowlist (watch list of signed AV/EDR paths); group by `hostName`, source process; aggregate `COUNT >= 1`; window 5m.
- **Relationship:** single subpattern.
- **Incident:** Critical; copy host, user, source process and command line where available. Treat any non-allowlisted hit as compromise until proven otherwise (guide §12).

## 7. Audit log cleared

- **Detects:** Windows Security audit log cleared (Event ID 1102) or audit policy changed to stop logging key categories (4719).
- **Why it matters:** Clearing logs is an anti-forensics step attackers take to erase evidence; a cleared log on a server is rarely legitimate and often marks the boundary of what you can still reconstruct (Windows pack Rule 12).
- **FortiSIEM fields & eventType:** `eventType` for Windows 1102 (and 4719 variant — verify current strings); `hostName`, `user` (who cleared it).
- **MITRE ATT&CK:** T1685.005 — Disable or Modify Tools: Clear Windows Event Logs; T1685.001 — Disable or Modify Windows Event Log (the 4719 half).
- **False positives:** Log-rotation tooling on poorly sized event logs, and administrators troubleshooting. Both are rare on servers; investigate every occurrence and fix log sizing so rotation never needs a clear.

**Subpattern spec:**

- **A:** filter `eventType = Win-Security-1102` (verify current) OR audit-policy-change eventType with a disabling change; group by `hostName`; aggregate `COUNT >= 1`; window 5m.
- **Relationship:** single subpattern. **Companion absence rule:** expected-event subpattern for the same host (any Security-log event) with a NOT relationship over 1h — catches the host that stops logging entirely, which a clear-event rule cannot see if forwarding dies with the log.
- **Incident:** High; copy host and clearing user. Also raise a source-health investigation: what else stopped arriving from this host?

## 8. New member added to a privileged group

- **Detects:** An account added to Domain Admins, Enterprise Admins, Schema Admins, local Administrators, or an equivalent privileged group/role (Windows 4728/4732/4756; Entra ID role assignment).
- **Why it matters:** Privilege escalation through group membership is quiet and durable — one event grants the attacker administrative reach everywhere (Active Directory and Entra ID packs).
- **FortiSIEM fields & eventType:** `eventType` for group-member-added (Windows 4728/4732/4756 as parsed — verify current) and IdP role-assignment equivalents; attributes: group name, added account (`user`/target account), actor account, `hostName`/domain controller.
- **MITRE ATT&CK:** T1098.007 — Account Manipulation: Additional Local or Domain Groups.
- **False positives:** Legitimate admin provisioning and break-glass account use. Require change tickets for privileged-group changes and alert on any change without one; temporary memberships should auto-expire.

**Subpattern spec:**

- **A:** filter `eventType IN (group-membership-added group)` AND group name IN watch list `Privileged-Groups` (Domain Admins, Enterprise Admins, Schema Admins, Administrators, plus your IdP privileged roles); group by group name, added account; aggregate `COUNT >= 1`; window 5m.
- **Relationship:** single subpattern.
- **Incident:** Critical; copy group, added account, actor. Exception only for your provisioning automation's service account *with* a matching change window — and review that exception monthly.

## 9. DNS tunnelling indicators

- **Detects:** A host issuing many DNS queries with very long subdomains (50+ characters) to one registrable domain within an hour — the shape of data encoded into DNS lookups.
- **Why it matters:** DNS is almost always allowed out, so attackers tunnel command-and-control and exfiltrated data through it. Length and volume together separate tunnelling from normal lookups (Firewall pack Rule 9).
- **FortiSIEM fields & eventType:** `eventType` in DNS-query group (DNS server logs, FortiGate DNS logs, or passive DNS via flow — verify current); attributes: query name, source host/IP, resolver. Long-label test via regex on the query-name attribute; registrable-domain grouping may need a parser-extracted domain attribute — add one in the parser if your DNS events only carry the full query name (guide §4).
- **MITRE ATT&CK:** T1071.004 — Application Layer Protocol: DNS; T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol: DNS.
- **False positives:** Some security products and CDNs use long hostnames; DNS-over-HTTPS clients generate odd patterns. Allowlist known service domains by suffix (watch list); tunnelling usually targets one attacker-controlled domain with high distinct-query counts.

**Subpattern spec:**

- **A:** filter `eventType IN (DNS-query group)` AND query name matches `^([A-Za-z0-9-]{50,})\.` ; group by source host, registrable domain; aggregates `COUNT(matched events) >= 50` AND `COUNT(DISTINCT query name) >= 40`; window 1h.
- **Relationship:** single subpattern.
- **Incident:** High; copy host, domain, query count. Tune the length/count pair per resolver population — start by hunting (guide §9) to see your estate's legitimate long-label domains.

## 10. Large outbound data transfer

- **Detects:** One host sending an unusually large volume of data externally (starting threshold: 500 MB in one hour to external destinations).
- **Why it matters:** Exfiltration is the point of most intrusions. A workstation that normally sends megabytes suddenly sending gigabytes is worth an immediate look (Firewall pack Rule 5).
- **FortiSIEM fields & eventType:** traffic-flow events (`phEventCategory = 4`) or firewall session logs; attributes: source host/IP, `destIpAddr`, sent-bytes attribute (confirm name in your flow parser — verify current). Exclude internal destinations via a CMDB/internal-network condition or watch list of internal ranges.
- **MITRE ATT&CK:** T1048 — Exfiltration Over Alternative Protocol; T1567 — Exfiltration Over Web Service (where the destination is a file-sharing service).
- **False positives:** Backups, cloud sync, video uploads, software distribution. Baseline per host role: servers that legitimately move data get higher thresholds and destination allowlists (CMDB device groups); workstations rarely justify 500 MB/hour to unknown destinations.

**Subpattern spec:**

- **A:** filter `eventType IN (traffic-flow / firewall-session group)` AND destination external; group by source host; aggregate `SUM(sentBytes) >= 500 MB`; window 1h.
- **Relationship:** single subpattern. **Baseline variant:** where profile rules are supported (verify current), replace the fixed sum with "≥ 5× the host's 14-day hourly baseline" per CMDB role — same subpattern, smarter threshold.
- **Incident:** High; copy host, total bytes, top destination. Pair with Rule 3: large transfer *to a watch-listed IP* is Critical on first occurrence.

## Tuning notes for the pack

- **Shadow before you page.** Every rule here should spend its first week with notifications off. Read the incidents, fix eventType/attribute mismatches, set exceptions with owners and expiry dates, and only then enable paging. FortiSIEM's rule test catches syntax; shadow mode catches reality.
- **Mind the group-by keys.** They are the correlation. Too coarse (host only) merges unrelated actors; too fine (host + user + process + minute) splits one attack into sub-threshold fragments. Rules 1, 4 and 5 are the teaching set: same logon data, three different group-by choices, three different detections.
- **CMDB is a tuning surface.** Several rules above get sharper with CMDB conditions (critical hosts, backup-role hosts, service-account groups). That sharpness is borrowed from inventory accuracy — when a rule misbehaves, check the CMDB before the threshold (guide §14).
- **Watch lists need owners.** `TI-Malware-IPs`, `Privileged-Groups`, allowlists: each list gets a named owner, a review cadence, and expiry where indicators are concerned. An unowned watch list is a false-positive generator with a delay fuse.
- **Parser reality check.** Subpatterns match parsed attributes. Before debugging a rule that never fires, open one real event in Analytics and confirm the `eventType` and every attribute the filter tests are actually populated for that source. Most "rule bugs" are parser gaps — especially command-line attributes (Rules 2, 6) and byte counts (Rule 10).
- **Severity is a system.** Rules 2, 6 and 8 are near-certain signals (Critical). Rules 1 and 5 page only in their followed-by shape. Rules 9 and 10 are investigation-grade until baselined. If everything pages, nothing does.
