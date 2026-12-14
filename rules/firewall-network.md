# Rule Pack — Firewall & Network

> Part 12 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are firewall logs (allow/deny decisions), DNS logs, and network flow records (NetFlow / IPFIX) unless stated otherwise.

## 1. Port scanning (many ports, one source)

- **Detects:** One external address probing many different ports on one internal host in a short time — the classic reconnaissance scan.
- **Why it matters:** Scanning is how attackers find what's open before they attack. Catching the scan gives the SOC a warning hours or days before the real attempt.
- **Log source & key fields:** Firewall deny logs. Group by `source_ip`, count distinct `destination_port` in a window (e.g. 20+ ports in 5 minutes). A scan often shows as a burst of denied connections.
- **MITRE ATT&CK:** T1046 — Network Service Discovery.
- **False positives:** Vulnerability scanners, asset-discovery tools, and monitoring systems scan by design. Allowlist their addresses; alert on first-seen scanners.

## 2. Host sweep (one port, many hosts)

- **Detects:** One source address connecting to the same port on many different internal hosts — a sweep looking for one vulnerable service across the network.
- **Why it matters:** A sweep means the attacker already knows which service they want (for example, RDP on port 3389) and is looking for every machine that runs it.
- **Log source & key fields:** Firewall logs. Group by `source_ip` + `destination_port`, count distinct `destination_ip` in a window (e.g. 20+ hosts in 5 minutes).
- **MITRE ATT&CK:** T1046 — Network Service Discovery.
- **False positives:** Patch-management and configuration tools sweep the network legitimately. Allowlist their addresses.

## 3. Inbound connection attempts to management ports

- **Detects:** External addresses trying to reach management services — SSH (22), RDP (3389), SMB (445), WinRM (5985/5986) — from the internet.
- **Why it matters:** Management ports are the front door to servers. Any inbound attempt from the internet is either a misconfiguration or an attack; either way, the SOC needs to know.
- **Log source & key fields:** Firewall deny/allow logs. `destination_port` in (22, 3389, 445, 5985, 5986), `source_ip` external, `action` = deny or allow. An *allowed* attempt is more serious than a denied one.
- **MITRE ATT&CK:** T1133 — External Remote Services.
- **False positives:** Legitimate remote administration through a VPN gateway — but that traffic should arrive from the VPN's address, not from random internet addresses. Confirm the source is the approved gateway.

## 4. Outbound connection to a known-bad address

- **Detects:** An internal host connecting to an IP address or domain on a threat-intelligence blocklist — a known command-and-control server, phishing host, or malware distribution point.
- **Why it matters:** This is the strongest network signal there is: the host is already talking to infrastructure the security community has identified as malicious. It usually means an infection is active.
- **Log source & key fields:** Firewall allow logs + DNS logs, enriched with a threat-intelligence feed. Key fields: `source_ip` (internal host), `destination_ip` / `destination_domain`, the feed's verdict and category.
- **MITRE ATT&CK:** T1090.002 — Proxy: External Proxy; T1071 — Application Layer Protocol (refine to T1071.001 Web Protocols only when the flow evidence identifies the protocol; the dialect packs map this detection, U3, to T1071).
- **False positives:** Blocklists occasionally flag shared hosting or content-delivery addresses. Check the feed's confidence and age, and confirm the destination isn't a shared service the business uses.

## 5. Large outbound data transfer (possible exfiltration)

- **Detects:** An internal host sending an unusually large amount of data to an external address — far above its normal baseline.
- **Why it matters:** Attackers steal data by sending it out. A sudden multi-gigabyte upload from a workstation or a database server is one of the few exfiltration signals that doesn't depend on knowing the attacker's tools.
- **Log source & key fields:** Firewall logs or NetFlow/IPFIX records. Sum `bytes_out` per (`source_ip`, `destination_ip`) over a window (e.g. 1 hour), and compare against the host's baseline. Alert on multiples of normal volume, not on absolute size alone.
- **MITRE ATT&CK:** T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol; T1041 — Exfiltration Over C2 Channel.
- **False positives:** Backups, cloud sync tools, and video calls move large volumes legitimately. Baseline per host and per destination; alert on deviations from *that host's* normal, not on a fixed number.

## 6. SMB or RDP exposed to the internet

- **Detects:** A firewall rule that allows inbound SMB (445) or RDP (3389) traffic from anywhere on the internet — an exposure, not an attack, but one of the most dangerous misconfigurations there is.
- **Why it matters:** Exposed RDP and SMB are how ransomware gangs get in. Detecting the exposure matters more than detecting the attack, because closing it prevents the attack entirely.
- **Log source & key fields:** Firewall configuration / rule audit logs, plus allowed inbound connections on ports 445/3389 from external addresses. The check is: does a rule exist that permits this, and has it been used?
- **MITRE ATT&CK:** T1133 — External Remote Services; T1021.002 — Remote Services: SMB/Windows Admin Shares.
- **False positives:** Occasionally a deliberate, documented exception exists (a vendor needing RDP). It should be in the exception register with an expiry date; anything else is a finding.

## 7. Firewall rule or policy changed

- **Detects:** A change to the firewall's rule set or policy — a rule added, removed, or modified, or the firewall's logging turned off.
- **Why it matters:** Attackers who can change firewall rules can open a hole for themselves and close the logging that would record it. Even an innocent misconfiguration here can expose the whole network.
- **Log source & key fields:** Firewall management/audit logs. Fields: the administrator account, the rule changed, the old and new values, the source of the change (console, API, automation).
- **MITRE ATT&CK:** T1686 — Disable or Modify System Firewall.
- **False positives:** Legitimate changes by network administrators during change windows. Require a change ticket; anything outside a window, or by an unusual account, is high severity.

## 8. Firewall administrator login from an unusual source

- **Detects:** A login to the firewall's management interface from an address, country, or time that is unusual for that administrator.
- **Why it matters:** The firewall's admin account is one of the most powerful in the environment. A compromised admin login gives the attacker control of the network boundary itself.
- **Log source & key fields:** Firewall admin audit logs. Fields: `username`, `source_ip`, time, authentication result. Enrich with the admin's normal login pattern (first-seen source logic).
- **MITRE ATT&CK:** T1078 — Valid Accounts.
- **False positives:** Administrators travelling or working from a new VPN exit node. Confirm with the administrator directly — a two-minute check beats a missed compromise.

## 9. DNS tunnelling indicators

- **Detects:** DNS queries that look like data being smuggled out — very long domain names, unusually high query volumes to one domain, or heavy use of TXT records, all from one host.
- **Why it matters:** DNS is almost always allowed out, so attackers hide stolen data inside DNS queries. It is slow but nearly invisible to firewalls that only watch web traffic.
- **Log source & key fields:** DNS logs (resolver or firewall DNS inspection). Key signals: query length (e.g. labels over 50 characters), query count per host per minute, TXT record ratio, entropy of the queried names.
- **MITRE ATT&CK:** T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol; T1071.004 — Application Layer Protocol: DNS.
- **False positives:** Antivirus and software-update services generate long, high-volume DNS queries legitimately. Baseline the known services and alert on the rest.

## 10. Beaconing (regular callbacks to an external host)

- **Detects:** An internal host contacting the same external address at strikingly regular intervals — every 60 seconds, every 5 minutes — over a long period.
- **Why it matters:** Malware phones home on a timer. Human browsing is irregular; a perfect rhythm is a machine talking to its controller. Beaconing is one of the most reliable signs of an established infection.
- **Log source & key fields:** Firewall logs or NetFlow. For each (internal host, external address) pair, measure the interval between connections: low variance over many connections (e.g. 50+ connections with near-identical spacing) is the signal.
- **MITRE ATT&CK:** T1071.001 — Application Layer Protocol: Web Protocols.
- **False positives:** Software updaters, chat clients, and cloud sync tools also beacon. Distinguish by destination (known vendor vs unknown host), interval, and data volume.

## 11. VPN login anomalies

- **Detects:** Unusual VPN authentication patterns — many failed logins, logins from new countries, or a single account logging in from two distant places at once.
- **Why it matters:** The VPN is the remote front door. Stolen VPN credentials give an attacker the same access as an employee, from anywhere in the world.
- **Log source & key fields:** VPN gateway logs. Fields: `username`, `source_ip`, country, authentication result, MFA result. Rules: failure bursts (T1110.001), first-seen country, and simultaneous logins from distant locations.
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing; T1078 — Valid Accounts.
- **False positives:** Travelling employees and shared accounts (which should be eliminated, not tolerated). Confirm with the user — a quick message resolves most alerts.

## 12. Firewall or collector stops sending logs

- **Detects:** A log source going quiet — the firewall's event volume dropping to zero or far below its baseline.
- **Why it matters:** A silent firewall is a blind SOC. Attackers disable logging before attacking; a crashed collector has the same effect. Either way, the SOC is flying blind and must know immediately.
- **Log source & key fields:** The SIEM's own ingestion metrics: events per minute per source, compared against a rolling baseline. Alert when a source drops to zero for a defined period (e.g. 10 minutes) or falls below a threshold.
- **MITRE ATT&CK:** T1685 — Disable or Modify Tools (the v20 Defense Impairment technique covering tampered logging agents and sensors; a source that stops sending logs has lost the telemetry this technique protects).
- **False positives:** Planned maintenance and network outages. Correlate with the change calendar; anything unplanned is treated as an incident until proven otherwise.

## 13. Security management console acted on without an admin login

- **Detects:** A firewall, VPN, or network-security management console carrying out a privileged action — a configuration change, a new administrator, a new SSH key, or a command execution — with no matching successful administrator login from the same source shortly before it, or with the action arriving from a source that is not on the console's trusted-host list.
- **Why it matters:** The management plane controls every device behind it, so one bypass there outweighs one compromised firewall. In December 2026 an improper-authentication flaw in a widely used firewall manager (CVE-2026-147577, added to CISA's Known Exploited Vulnerabilities catalog on 10 December 2026) let an unauthenticated remote attacker run commands on the console that manages the whole firewall estate. Patching closes the hole; this rule catches the attempt and any console still exposed.
- **Log source & key fields:** Management-console audit and system logs, plus network logs for connections to the console. Fields: `source_ip`, `admin_user`, `action`, `object_changed`, `auth_result`, `timestamp`. Alert on a privileged `action` with no preceding successful `auth_result` for that source in a short window, on any admin action from outside the trusted-host list, and on new keys or accounts appearing in temporary or staging locations the vendor flags as indicators.
- **MITRE ATT&CK:** T1190 — Exploit Public-Facing Application; T1133 — External Remote Services.
- **False positives:** Automation and orchestration tools that push configuration through an API token rather than an interactive login, and administrators working from a new jump host. Allowlist those by service identity and source together, and require a change ticket for interactive admin actions outside the trusted-host list.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Port Scan From Single Source
logsource: {category: firewall}
detection:
  denied: {action: deny}
  condition: denied | count(distinct dst_port) by src_ip > 50 in 5m
level: medium
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
