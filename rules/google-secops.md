# Rule Pack — Google SecOps (YARA-L)

> Part 20 of the SOC & SIEM Fundamentals series — a platform-implementation pack (translations of the 137 platform-neutral detections; see the [SIEM Platforms section](../guides/siem-platforms/README.md) for the counting convention). Each rule is explained, not just listed: what it detects, why it matters, the UDM fields behind it, its MITRE ATT&CK mapping, and its false positives — and each is expressed as a working-shaped **YARA-L 2.0** rule for Google SecOps. These are translations of this repository's highest-value platform-neutral detections (Windows, Entra ID, EDR, network, and email packs) into SecOps' detection language, so you can see exactly how a generic use case becomes a UDM rule. Read the companion guide, [Google SecOps guide](../guides/siem-platforms/google-secops.md), for the platform concepts (UDM, parsers, retrohunt, UEBA) behind these rules.

How to use this pack: paste a rule into the SecOps rule editor, run it as a **retrohunt** over 30–90 days first, and tune thresholds and exclusions against what it matches in *your* data before enabling live alerting. Field names follow UDM conventions; if your parser for a source populates a field differently (for example `target.user.userid` versus `principal.user.userid` for the account being logged into), adjust the placeholder conditions — the detection logic stays the same. Every threshold is a starting point, not a magic number.

> **Validation status:** Syntax-reviewed against YARA-L 2.0 semantics; not compiled against a live tenant. Run each rule in the rule editor / as a retrohunt before enabling alerting (verify current field paths and function signatures).

A note on risk scores: `outcome` blocks below set `risk_score` values that feed entity risk (UEBA). Single-event, high-confidence rules carry higher scores; noisy-but-useful signals carry lower ones so they accumulate rather than page. Tune them as a set, not one by one.

## 1. Brute force followed by successful logon

- **Detects:** Ten or more failed logons for one user within 10 minutes, followed by a successful logon for the same user in the same window.
- **Why it matters:** Failed logons alone are noise; a success at the end of a failure burst is the signature of a guessed or sprayed password finally working. This is the highest-value identity correlation in most SOCs (see Windows pack Rule 1 and Entra ID pack).
- **UDM fields:** `metadata.event_type = "USER_LOGIN"`, `security_result.action` (`BLOCK`/`ALLOW`), `target.user.userid`, `principal.ip`. Works across Windows (4625/4624), Entra ID, and Okta parsers because all normalize to `USER_LOGIN`.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** Users with stale saved credentials on a second device, and service accounts with an expired password retrying. Exclude known service accounts by name pattern, and check whether the success came from the user's usual device before escalating.

```yara
rule secops_brute_force_then_success {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "10+ failed logons then a success for one user in 10 minutes"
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
    $failed_count = count_distinct($fail.metadata.id)
    $risk_score = max(80)

  condition:
    $fail and $ok and $failed_count >= 10
}
```

## 2. Password spraying across many accounts

- **Detects:** One source IP failing logons against many distinct user accounts (10+ distinct users) within 30 minutes, with few failures per account.
- **Why it matters:** Spraying tries one or two common passwords against every account, staying under per-account lockout thresholds. Per-user brute-force rules miss it; only the distinct-user count from one source reveals it.
- **UDM fields:** `metadata.event_type = "USER_LOGIN"`, `security_result.action = "BLOCK"`, `principal.ip`, `target.user.userid` (counted distinctly in `outcome`).
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** NAT gateways and VPN egress points aggregate many legitimate users behind one IP. Exclude known egress IPs, and require the failures to span accounts that do not normally share that egress.

```yara
rule secops_password_spraying {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "One source IP failing logons for 10+ distinct users in 30 minutes"
    severity = "High"
    mitre_attack_technique = "T1110.003"

  events:
    $e.metadata.event_type = "USER_LOGIN"
    $e.security_result.action = "BLOCK"
    $e.principal.ip = $src_ip

  match:
    $src_ip over 30m

  outcome:
    $distinct_users = count_distinct($e.target.user.userid)
    $failed_count = count($e.metadata.id)
    $risk_score = max(75)

  condition:
    $e and $distinct_users >= 10 and $failed_count >= 20
}
```

> **Variant worth adding:** spray-then-success — the same source IP fails against 10+ distinct accounts *and* then logs on successfully (any account) within 1 hour. Join on `principal.ip`, require `$distinct_failed_users >= 10` with a later `ALLOW` event from the same IP, and exclude your VPN/NAT egress with a `%soc_trusted_egress_cidrs` CIDR list. That variant is the one that pages; spraying alone is a contributor.

## 3. Impossible travel

- **Detects:** Two successful logons for one user from geographically distant locations within a time window too short for physical travel (for example two different countries within 2 hours).
- **Why it matters:** A stolen password or session token used from another continent produces exactly this pattern. It is one of the strongest single indicators of account takeover (see Entra ID pack).
- **UDM fields:** `metadata.event_type = "USER_LOGIN"`, `security_result.action = "ALLOW"`, `target.user.userid`, `principal.ip`, and the GeoIP-enriched location fields (`principal.ip_geo_artifact.location.*`; some parsers populate `principal.location` from vendor geo — use whichever your data fills, and keep the `!= ""` guards so un-geolocated logons don't false-fire). A distance-based variant using `math.geo_distance` is in the implementation guide (verify current function signature).
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** Corporate VPN egress in another country, mobile carrier NAT changes, and users who genuinely fly. Allowlist VPN egress ranges, and treat same-country region changes as lower severity than intercontinental jumps.

```yara
rule secops_impossible_travel {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Successful logons for one user from two countries within 2 hours"
    severity = "High"
    mitre_attack_technique = "T1078"

  events:
    $a.metadata.event_type = "USER_LOGIN"
    $a.security_result.action = "ALLOW"
    $b.metadata.event_type = "USER_LOGIN"
    $b.security_result.action = "ALLOW"
    $a.target.user.userid = $user
    $b.target.user.userid = $user
    $a.principal.ip_geo_artifact.location.country_or_region != ""
    $b.principal.ip_geo_artifact.location.country_or_region != ""
    $a.principal.ip_geo_artifact.location.country_or_region != $b.principal.ip_geo_artifact.location.country_or_region
    not $a.principal.ip in cidr %soc_vpn_egress_cidrs
    not $b.principal.ip in cidr %soc_vpn_egress_cidrs
    $b.metadata.event_timestamp.seconds > $a.metadata.event_timestamp.seconds

  match:
    $user over 2h

  outcome:
    $risk_score = max(85)

  condition:
    $a and $b
}
```

## 4. MFA fatigue (push bombing)

- **Detects:** Repeated MFA push notifications denied or ignored for one user (5+ in 10 minutes), especially when followed by an approval.
- **Why it matters:** Attackers with a stolen password spam push approvals until a tired user taps "approve." The denial burst is visible in identity logs before the approval lands (see Entra ID pack).
- **UDM fields:** `metadata.event_type = "USER_LOGIN"` with MFA detail in `security_result` (category/description indicating MFA denial), `target.user.userid`. Exact MFA fields vary by IdP parser — map your provider's MFA result into the conditions.
- **MITRE ATT&CK:** T1621 — Multi-Factor Authentication Request Generation.
- **False positives:** Users with a phone repeatedly re-prompting due to a broken authenticator app. The follow-up approval after denials is the high-confidence shape; denials alone warrant a user check-in, not an incident.

```yara
rule secops_mfa_fatigue {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "5+ denied MFA pushes for one user in 10 minutes, then an approval"
    severity = "High"
    mitre_attack_technique = "T1621"

  events:
    $deny.metadata.event_type = "USER_LOGIN"
    $deny.security_result.action = "BLOCK"
    $deny.security_result.category = "AUTH_VIOLATION"
    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $deny.target.user.userid = $user
    $ok.target.user.userid = $user
    $ok.metadata.event_timestamp.seconds > $deny.metadata.event_timestamp.seconds

  match:
    $user over 10m

  outcome:
    $denied_count = count_distinct($deny.metadata.id)
    $risk_score = max(90)

  condition:
    $deny and $ok and $denied_count >= 5
}
```

## 5. LSASS memory access

- **Detects:** A process opening LSASS memory with read access — the step every credential-dumping tool must take (Sysmon Event ID 10 normalized to a process-access event).
- **Why it matters:** LSASS holds reusable credentials and tickets; dumping it enables lateral movement across the estate (Windows pack Rule 7, `SOC-WIN-007`).
- **UDM fields:** `metadata.event_type = "PROCESS_OPEN"` (or your EDR parser's equivalent), `target.process.file.full_path` ending in `lsass.exe`, `principal.process.file.full_path`, `principal.process.command_line`, `principal.hostname`.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** Antivirus/EDR agents and some SSO components legitimately access LSASS. Allowlist by signed image path and publisher, and re-check the allowlist after vendor updates.

```yara
rule secops_lsass_access {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Process opens LSASS memory (credential dumping indicator)"
    severity = "Critical"
    mitre_attack_technique = "T1003.001"

  events:
    $e.metadata.event_type = "PROCESS_OPEN"
    $e.target.process.file.full_path = /(?i)\\lsass\.exe$/
    not $e.principal.process.file.full_path = /(?i)(MsMpEng\.exe|SenseIR\.exe|csfalconservice\.exe)$/

  outcome:
    $risk_score = 95

  condition:
    $e
}
```

## 6. Shadow copy deletion

- **Detects:** A process invoking shadow-copy deletion (`vssadmin delete shadows`, `wmic shadowcopy delete`, or equivalent) on any host.
- **Why it matters:** Ransomware deletes shadow copies first so victims cannot roll back files for free. The action has almost no legitimate everyday use and fires minutes before encryption (EDR pack Rule 1).
- **UDM fields:** `metadata.event_type = "PROCESS_LAUNCH"`, `target.process.command_line` (the launched process is the **target** in a process launch; the parent is `principal.process`), `principal.process.file.full_path` (parent, for allowlisting), `principal.hostname`, `principal.user.userid`.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup software rotating snapshots. Allowlist the signed backup agent and its service account — not the command itself, because the same command typed interactively is exactly what you want to catch. Pair this rule with a rehearsed host-isolation playbook.

```yara
rule secops_shadow_copy_deletion {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Shadow copy deletion command executed (ransomware precursor)"
    severity = "Critical"
    mitre_attack_technique = "T1490"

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
    $risk_score = 100

  condition:
    $e
}
```

## 7. Audit log cleared

- **Detects:** Windows Security audit log cleared (Event ID 1102) or audit policy changed to stop logging key categories.
- **Why it matters:** Clearing logs is an anti-forensics step attackers take to erase evidence; a cleared log on a server is rarely legitimate and often marks the boundary of what you can still reconstruct (Windows pack).
- **UDM fields:** `metadata.event_type` for the audit-log event as your Windows parser maps it (commonly a `GENERIC_EVENT`/`SETTING_MODIFICATION` with the Windows event ID preserved in `metadata.product_event_type` or `additional.fields`). Match on the product event type `1102` and the host.
- **MITRE ATT&CK:** T1685.005 — Disable or Modify Tools: Clear Windows Event Logs.
- **False positives:** Log-rotation tooling on poorly sized event logs, and administrators troubleshooting. Both are rare on servers; investigate every occurrence and fix log sizing so rotation never needs a clear.

```yara
rule secops_audit_log_cleared {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Windows Security audit log cleared (Event ID 1102)"
    severity = "High"
    mitre_attack_technique = "T1685.005"

  events:
    $e.metadata.vendor_name = "Microsoft"
    $e.metadata.product_event_type = "1102"

  outcome:
    $risk_score = 85

  condition:
    $e
}
```

## 8. New member added to a privileged group

- **Detects:** An account added to Domain Admins, Enterprise Admins, or an equivalent privileged group (Windows 4728/4732/4756, Entra ID role assignment).
- **Why it matters:** Privilege escalation through group membership is quiet and durable — one event grants the attacker administrative reach everywhere (Active Directory and Entra ID packs).
- **UDM fields:** `metadata.event_type = "GROUP_MODIFICATION"` (or your parser's mapping), `target.group.group_display_name`, `target.user.userid` (the added account), `principal.user.userid` (who made the change).
- **MITRE ATT&CK:** T1098.007 — Account Manipulation: Additional Local or Domain Groups.
- **False positives:** Legitimate admin provisioning and break-glass account use. Require change tickets for privileged-group changes and alert on any change without one; temporary memberships should auto-expire.

```yara
rule secops_privileged_group_add {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Account added to Domain Admins or equivalent privileged group"
    severity = "Critical"
    mitre_attack_technique = "T1098.007"

  events:
    $e.metadata.event_type = "GROUP_MODIFICATION"
    (
      $e.target.group.group_display_name = /(?i)^domain admins$/ or
      $e.target.group.group_display_name = /(?i)^enterprise admins$/ or
      $e.target.group.group_display_name = /(?i)^schema admins$/ or
      $e.target.group.group_display_name = /(?i)^administrators$/
    )
    $e.security_result.action = "ALLOW"

  outcome:
    $risk_score = 95

  condition:
    $e
}
```

## 9. DNS tunnelling indicators

- **Detects:** A host issuing many DNS queries with very long subdomains (50+ characters) to one registrable domain within an hour — the shape of data encoded into DNS lookups.
- **Why it matters:** DNS is almost always allowed out, so attackers tunnel command-and-control and exfiltrated data through it. Length and volume together separate tunnelling from normal lookups (Firewall & Network pack).
- **UDM fields:** `metadata.event_type = "NETWORK_DNS"`, `network.dns.questions.name`, `principal.hostname`/`principal.ip`, `target.ip` (resolver).
- **MITRE ATT&CK:** T1071.004 — Application Layer Protocol: DNS; T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol: DNS.
- **False positives:** Some security products and CDNs use long hostnames, and DNS-over-HTTPS clients generate odd patterns. Allowlist known service domains by suffix; tunnelling usually targets one attacker-controlled domain with high query counts.

```yara
rule secops_dns_tunnelling {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "50+ long-subdomain DNS queries from one host to one domain in 1 hour"
    severity = "High"
    mitre_attack_technique = "T1071.004"

  events:
    $e.metadata.event_type = "NETWORK_DNS"
    $e.network.dns.questions.name = /^([a-z0-9-]{50,})\./ nocase
    $e.principal.hostname = $host
    strings.extract_domain($e.network.dns.questions.name) = $domain

  match:
    $host, $domain over 1h

  outcome:
    $query_count = count($e.metadata.id)
    $distinct_names = count_distinct($e.network.dns.questions.name)
    $risk_score = max(80)

  condition:
    $e and $query_count >= 50 and $distinct_names >= 40
}
```

## 10. Beaconing to a rare external destination

- **Detects:** One host making repeated connections (20+ in an hour) to the same external IP that few or no other hosts contact.
- **Why it matters:** Malware beacons home on a timer. Regular, repeated connections to a destination nobody else uses are a classic command-and-control shape (Firewall & Network pack).
- **UDM fields:** `metadata.event_type = "NETWORK_CONNECTION"`, `principal.hostname`, `target.ip`, `network.sent_bytes`. Rarity is approximated here by volume from a single host; enrich with asset data to suppress known update servers.
- **MITRE ATT&CK:** T1071.001 — Application Layer Protocol: Web Protocols; T1571 — Non-Standard Port (where applicable).
- **False positives:** Software update checks, telemetry agents, and monitoring heartbeats all beacon legitimately. Baseline by destination and process; the malicious shape is a rare destination plus a process that has no business phoning home.

```yara
rule secops_beaconing_rare_destination {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "20+ connections from one host to one external IP in 1 hour"
    severity = "Medium"
    mitre_attack_technique = "T1071.001"

  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $e.principal.hostname = $host
    $e.target.ip = $dst
    not $e.target.ip in cidr %soc_internal_cidrs

  match:
    $host, $dst over 1h

  outcome:
    $conn_count = count($e.metadata.id)
    $bytes_out = sum($e.network.sent_bytes)
    $risk_score = max(60)

  condition:
    $e and $conn_count >= 20
}
```

## 11. Mailbox forwarding rule created

- **Detects:** A mailbox rule created (or mailbox forwarding set) that forwards or redirects mail to an external address.
- **Why it matters:** Business-email-compromise attackers add silent forwarding to keep reading a victim's mail after the password is reset. The rule creation is a small, high-confidence event in mailbox audit logs (Email & Phishing and Entra ID packs).
- **UDM fields:** `metadata.event_type` for the mailbox audit operation as your Microsoft 365/Google parser maps it (look for operations like `New-InboxRule`, `Set-Mailbox` with forwarding parameters, preserved in `metadata.product_event_type` or `additional.fields`), `principal.user.userid`, `target.user.userid`.
- **MITRE ATT&CK:** T1114.003 — Email Collection: Email Forwarding Rule.
- **False positives:** Users forwarding to a personal mailbox (against most policies, but common) and shared-mailbox workflows. Alert on external destinations; allowlist approved internal forwarding patterns.

```yara
rule secops_mailbox_forwarding_rule {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Mailbox forwarding/inbox rule created pointing outside the organization"
    severity = "High"
    mitre_attack_technique = "T1114.003"

  events:
    $e.metadata.product_event_type = /(?i)(New-InboxRule|Set-InboxRule|Set-Mailbox)/
    $e.additional.fields["ForwardTo"] = /.+@.+/ nocase
    not $e.additional.fields["ForwardTo"] = /(?i)@(example\.com|example\.org)$/

  outcome:
    $risk_score = 85

  condition:
    $e
}
```

## 12. Large outbound data transfer

- **Detects:** One host sending an unusually large volume of data externally (starting threshold: 500 MB in one hour to external destinations).
- **Why it matters:** Exfiltration is the point of most intrusions. A workstation that normally sends megabytes suddenly sending gigabytes is worth an immediate look (Firewall & Network and Web Application packs).
- **UDM fields:** `metadata.event_type = "NETWORK_CONNECTION"`, `principal.hostname`, `network.sent_bytes`, `target.ip`.
- **MITRE ATT&CK:** T1048 — Exfiltration Over Alternative Protocol; T1567 — Exfiltration Over Web Service (where the destination is a file-sharing service).
- **False positives:** Backups, cloud sync, video uploads, and software distribution. Baseline per host role: servers that legitimately move data get higher thresholds and destination allowlists; workstations rarely justify 500 MB/hour to unknown destinations.

```yara
rule secops_large_outbound_transfer {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "One host sent 500MB+ externally within 1 hour"
    severity = "High"
    mitre_attack_technique = "T1048"

  events:
    $e.metadata.event_type = "NETWORK_CONNECTION"
    $e.principal.hostname = $host
    not $e.target.ip in cidr %soc_internal_cidrs

  match:
    $host over 1h

  outcome:
    $bytes_out = sum($e.network.sent_bytes)
    $risk_score = max(75)

  condition:
    $e and $bytes_out >= 500000000
}
```

## 13. Threat-intelligence indicator match

- **Detects:** An outbound connection to an IP present in your ingested IOC context, via an entity-graph join — the same "TI IP match" the other three dialect packs implement as U3. A domain variant follows for the earlier, resolution-time signal. (For Google's own indicators, Applied Threat Intelligence curated detections do this matching for you — see the note under the rule.)
- **Why it matters:** A TI match connects your telemetry to a known campaign. With long retention, the same rule retrohunts history when new indicators publish — answering "were we hit before we knew?" (see the implementation guide's TI section).
- **UDM fields:** `target.ip` / `target.hostname` on the connection, joined to entity context (`graph.entity.ip`); `security_result.category` / `security_result.threat_name` where TI enrichment populates them. Field paths for enrichment vary by tenant configuration — confirm yours in the rule editor's field picker.
- **MITRE ATT&CK:** T1071 — Application Layer Protocol (command-and-control indicator contact); refine to a sub-technique (T1071.001 Web Protocols, T1071.004 DNS) only when feed context identifies the protocol. All four dialect packs map U3 to T1071 for the same reason.
- **False positives:** Stale indicators, re-registered domains, and shared cloud/CDN IPs. Filter by indicator confidence and type, expire old indicators, and treat a match as a priority lead to investigate — not automatic proof of compromise.

```yara
rule secops_ti_ip_contact {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Outbound connection to an IP present in ingested IOC context (entity-graph join)"
    severity = "High"
    mitre_attack_technique = "T1071"

  events:
    $conn.metadata.event_type = "NETWORK_CONNECTION"
    $conn.target.ip = $ip
    $conn.principal.hostname = $host
    $ioc.graph.metadata.entity_type = "IP_ADDRESS"
    $ioc.graph.metadata.source_type = "ENTITY_CONTEXT"
    $ioc.graph.entity.ip = $ip

  match:
    $host, $ip over 1h

  outcome:
    $ioc_sources = array_distinct($ioc.graph.metadata.product_name)
    $conn_count = count_distinct($conn.metadata.id)
    $risk_score = max(80)

  condition:
    $conn and $ioc
}
```

**Domain variant** — fires earlier, at resolution time, before any connection exists. Map it to T1071.004 only when the feed identifies DNS as the C2 channel; otherwise keep T1071:

```yara
rule secops_ti_indicator_match {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "DNS query to a domain present in ingested IOC context (entity-graph join)"
    severity = "High"
    mitre_attack_technique = "T1071"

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

> **Prefer Applied Threat Intelligence where licensed.** Google's ATI curated detections already match your events against Mandiant indicators (including retroactively) with confidence prioritisation — enable those first (verify current entitlements). This rule is for indicators *you* ingest (ISACs, partners, your own IR) as entity context. The `source_type`/`product_name` values depend on how the feed is ingested; inspect a sample entity first (verify current). The same join pattern works for IPs (`entity.ip`) and file hashes (`entity.file.sha256`) — swap the event variable and entity type.

## 14. Risk accumulation: repeated low-severity anomalies for one user

- **Detects:** A user accumulating multiple weak signals in 24 hours — off-hours logons, first-seen host access, and unusual process launches — none conclusive alone.
- **Why it matters:** Slow intrusions and insider misuse rarely trip one loud rule. Risk-based alerting sums the weak signals per entity and alerts when the total crosses a threshold, with every contributor attached for the analyst (see the guide's UEBA section).
- **UDM fields:** `metadata.event_type` in (`USER_LOGIN`, `PROCESS_LAUNCH`), `principal.user.userid`/`target.user.userid`, `principal.hostname`, timestamps for the off-hours test (adjust the hour bounds to your timezone handling).
- **MITRE ATT&CK:** T1078 — Valid Accounts (behavioural accumulation; map contributors individually in triage).
- **False positives:** On-call engineers, travel, and project crunch periods all generate off-hours anomalies. This rule is a *risk contributor*, not a page: keep its risk score modest, let UEBA peer-group analytics arbitrate, and review top-risk users weekly instead of alerting per event.

```yara
rule secops_user_risk_accumulation {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "3+ off-hours logons plus 10+ process launches on the logon host for one user in 24h (risk contributor)"
    severity = "Medium"
    mitre_attack_technique = "T1078"

  events:
    $login.metadata.event_type = "USER_LOGIN"
    $login.security_result.action = "ALLOW"
    // Off-hours logon (22:00-06:00 local; set your timezone)
    (timestamp.get_hour($login.metadata.event_timestamp.seconds, "Asia/Kolkata") >= 22 or timestamp.get_hour($login.metadata.event_timestamp.seconds, "Asia/Kolkata") < 6)
    $login.target.user.userid = $user
    $proc.metadata.event_type = "PROCESS_LAUNCH"
    $proc.principal.user.userid = $user
    $proc.principal.hostname = $login.target.hostname

  match:
    $user over 24h

  outcome:
    $logon_count = count_distinct($login.metadata.id)
    $proc_count = count_distinct($proc.metadata.id)
    $risk_score = max(40)

  condition:
    $login and $proc and $logon_count >= 3 and $proc_count >= 10
}
```

## Tuning notes for the pack

- **Retrohunt before you alert.** Every rule here should spend its first week as a retrohunt over 30–90 days. Read the matches, fix parser field paths, set exclusions with owners and expiry dates, and only then enable live alerting.
- **Mind the match windows.** Windows that are too short miss slow attacks; too long drown you in coincidental joins. The windows above (10m–24h) are starting points matched to each behaviour's natural tempo.
- **Risk scores are a system.** Rules 5–8 are near-certain signals (85–100). Rules 1, 9 and 13 are high-confidence (80). Rules 10 and 14 are contributors (40–60) designed to accumulate in entity risk alongside UEBA analytics. If everything scores 90, nothing does.
- **Parser reality check.** YARA-L matches UDM, and UDM is only as good as your parsers. Before debugging a rule that never fires, search the raw events and confirm the fields it tests are actually populated for that source.
