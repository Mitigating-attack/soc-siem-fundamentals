# Rule Pack — Active Directory & Domain Controller

> Part 13 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are the Windows Security event log on domain controllers, unless stated otherwise. **Active Directory (AD)** is Microsoft's directory service: it holds every user, group, and computer in a Windows network, and the domain controller is the server that answers every authentication request. An attacker who controls AD controls the network.

## 1. Kerberoasting (service ticket requested with weak encryption)

- **Detects:** A user requesting a Kerberos service ticket (TGS) for a service account, using an encryption type that can be cracked offline — the classic Kerberoasting pattern.
- **Why it matters:** Service accounts often have weak, rarely-changed passwords and high privileges. An attacker who requests their ticket can crack it offline, without any further network contact, and then log in as the service account.
- **Log source & key fields:** Security event 4769 (a Kerberos service ticket was requested). Fields: `TargetUserName` (the service account), `TicketEncryptionType` — **0x17 (RC4)** is the weak type to watch for; `IpAddress` of the requester. Alert on RC4 tickets requested by ordinary user accounts.
- **MITRE ATT&CK:** T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting.
- **False positives:** Some legitimate services still use RC4. Baseline which accounts request RC4 tickets normally; alert on first-seen accounts and on requests from workstations rather than servers.

## 2. AS-REP roasting (pre-authentication disabled)

- **Detects:** A Kerberos authentication request for an account that has pre-authentication disabled — the account's ticket is returned encrypted with the account's password, and can be cracked offline.
- **Why it matters:** Accounts with pre-authentication disabled are a known weakness, often left over from old configurations. One request yields a crackable ticket for that account, with no password needed.
- **Log source & key fields:** Security event 4768 (a Kerberos authentication ticket was requested), with `PreAuthType` = 0 (no pre-authentication). Fields: `TargetUserName`, `IpAddress`. Combine with a list of accounts that have pre-authentication disabled.
- **MITRE ATT&CK:** T1558.004 — Steal or Forge Kerberos Tickets: AS-REP Roasting.
- **False positives:** Very few — pre-authentication should be enabled for every account. Any AS-REP roasting signal should be investigated, and the account should have pre-authentication re-enabled.

## 3. Golden ticket (forged Kerberos ticket-granting ticket)

- **Detects:** A Kerberos ticket-granting ticket (TGT) being used with a lifetime or encryption that doesn't match the domain's policy — the signature of a forged "golden ticket", which grants access as any user.
- **Why it matters:** A golden ticket is made with the domain's KRBTGT account hash. It gives the attacker domain-wide access that survives password changes, and it is one of the hardest attacks to detect — the ticket itself is cryptographically valid.
- **Log source & key fields:** Security event 4768 / 4769 on domain controllers. Key signals: ticket lifetime far longer than the domain policy (default 10 hours), RC4 encryption on a ticket from an account that normally uses AES, and TGTs used from machines the user never logs into.
- **MITRE ATT&CK:** T1558.001 — Steal or Forge Kerberos Tickets: Golden Ticket.
- **False positives:** Unusual ticket lifetimes can occur with legitimate service accounts. Baseline the domain's normal ticket lifetimes and encryption types; alert on outliers.

## 4. DCShadow (rogue domain controller)

- **Detects:** A machine registering itself as a domain controller and pushing changes to Active Directory — the DCShadow technique, which lets an attacker inject any AD change they want.
- **Why it matters:** DCShadow bypasses the normal replication controls. The attacker can create accounts, change group memberships, or alter permissions, and the changes look like they came from a legitimate domain controller.
- **Log source & key fields:** Directory Service event log on domain controllers: event 4929 (a directory service replica was added) and 4930, plus replication events from an unexpected source. Fields: the source machine, the replication partner.
- **MITRE ATT&CK:** T1207 — Rogue Domain Controller.
- **False positives:** Legitimate domain controller promotions generate the same events. Maintain a list of real domain controllers; any replication from a machine not on the list is an incident.

## 5. DCSync (replicating directory data)

- **Detects:** A non-domain-controller account requesting directory replication — the DCSync technique, which dumps password hashes for every account in the domain.
- **Why it matters:** DCSync is how attackers steal the credentials of every user, including the domain administrator, in a single request. It needs only the replication permission, which is often over-granted.
- **Log source & key fields:** Directory Service event log: event 4662 (an operation was performed on an object), with the object being the domain and the access being replication rights (`DS-Replication-Get-Changes`). Fields: the requesting account, the source machine.
- **MITRE ATT&CK:** T1003.006 — OS Credential Dumping: DCSync.
- **False positives:** Real domain controllers replicate constantly. Allowlist the known DCs; any replication request from a workstation or a non-DC server is an incident.

## 6. New account created, then added to a privileged group

- **Detects:** A new account being created and then added to a privileged group (Domain Admins, Enterprise Admins, Schema Admins) within a short window — the fastest path from a new account to total control.
- **Why it matters:** Attackers create their own account and promote it. The two events separately are common; together, in a short window, they are one of the strongest AD compromise signals.
- **Log source & key fields:** Security events 4720 (a user account was created) followed by 4728/4732/4756 (a member was added to a security-enabled group). Join on the account name, within a window of e.g. 1 hour.
- **MITRE ATT&CK:** T1136.001 — Create Account: Local Account (the creation step); T1098 — Account Manipulation (the privilege-grant step — adding the new account to a privileged group).
- **False positives:** Legitimate onboarding where a new administrator is created and given privileges. Require a change ticket; alert on any new account promoted without one.

## 7. Privileged group membership changed

- **Detects:** Any change to the membership of a privileged group — Domain Admins, Enterprise Admins, Schema Admins, Account Operators, Backup Operators, Print Operators.
- **Why it matters:** Group membership is how privileges are granted in AD. Adding one account to Domain Admins is equivalent to handing over the keys to the network.
- **Log source & key fields:** Security events 4728/4732/4756 (a member was added to a security-enabled global/local/universal group), 4729/4733/4757 (removed). Fields: the group name, the member added, the actor.
- **MITRE ATT&CK:** T1098 — Account Manipulation (adding an account to a privileged group grants it that group's permissions).
- **False positives:** Legitimate administration during change windows. Require a change ticket and, for Domain Admins specifically, a second approver.

## 8. Group Policy Object (GPO) changed

- **Detects:** A Group Policy Object being created, modified, or linked — the mechanism that pushes configuration, including scheduled tasks and logon scripts, to every machine in the domain.
- **Why it matters:** A malicious GPO is the most powerful persistence and distribution mechanism in a Windows network: one change can run code on every computer in the domain at next logon.
- **Log source & key fields:** Security events 5136 (a directory service object was modified) and 5137 (created), filtered to Group Policy objects; plus event 5139 (an object was moved). Fields: the GPO name, the change, the actor.
- **MITRE ATT&CK:** T1484.001 — Domain or Tenant Policy Modification: Group Policy Modification.
- **False positives:** Administrators change GPOs routinely. Require a change ticket; alert on GPOs modified outside windows, and on GPOs that add scheduled tasks, logon scripts, or new software.

## 9. AdminSDHolder / protected-group tampering

- **Detects:** A change to the AdminSDHolder object or to the security descriptor of a protected group — the mechanism AD uses to reset permissions on privileged accounts every hour.
- **Why it matters:** AdminSDHolder is a little-known but critical object: AD re-applies its permissions to every protected account hourly. An attacker who modifies it can grant themselves persistent permissions on every administrator account, surviving any manual cleanup.
- **Log source & key fields:** Security event 5136 (a directory service object was modified), filtered to the AdminSDHolder object. Fields: the change, the actor.
- **MITRE ATT&CK:** T1098 — Account Manipulation (tampering with the object that controls privileged accounts' permissions).
- **False positives:** Almost none — AdminSDHolder is changed very rarely. Any modification should be investigated immediately.

## 10. SID History injected (event 4765)

- **Detects:** An account being given a SID History entry — a record of a previous security identifier, which lets the account inherit the permissions of the old identity. (Verified: event 4765 is "SID History was added to an account"; event 4766 is the failed attempt.)
- **Why it matters:** SID History injection is a stealthy privilege-escalation technique: the attacker adds the SID of a privileged group to their own account's history, and the account silently gains those privileges.
- **Log source & key fields:** Security event 4765 on domain controllers. Fields: the account, the SID added, the actor.
- **MITRE ATT&CK:** T1134.005 — Access Token Manipulation: SID-History Injection.
- **False positives:** Legitimate SID History is used during domain migrations. Outside a migration project, any SID History addition is suspicious.

## 11. Password spray against the domain

- **Detects:** Failed logons for many different accounts from one source — the same spraying pattern, but against the domain controller rather than a single server.
- **Why it matters:** The domain controller is where every account lives. A spray here tests the whole organisation's passwords at once, and a single success gives the attacker a foothold with a real user account.
- **Log source & key fields:** Security event 4625 (an account failed to log on) on domain controllers. Group by source address, count distinct accounts in a window (e.g. 10+ accounts in 10 minutes).
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** Misconfigured services and scripts retrying stale credentials. Baseline the source; allowlist known service addresses.

## 12. NTLM relay indicators (unusual NTLM authentication)

- **Detects:** NTLM authentication being used in unusual ways — NTLM logons from machines that normally use Kerberos, or NTLM relayed from one machine to another.
- **Why it matters:** NTLM relay attacks let an attacker capture an authentication attempt and replay it against another server, gaining access without knowing the password. It is a common lateral-movement technique in Windows networks.
- **Log source & key fields:** Security events 4624 (logon type 3, network) with `AuthenticationPackageName` = NTLM, combined with NTLM audit logs (event 8001/8002 in the NTLM operational log). Key signals: NTLM from a machine that normally uses Kerberos, and NTLM logons to servers the user never accesses.
- **MITRE ATT&CK:** T1557.001 — Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay.
- **False positives:** Legacy applications and some services still require NTLM. Baseline which systems legitimately use NTLM and alert on the rest.

## 13. Domain controller security log cleared

- **Detects:** The Security event log being cleared on a domain controller — the most dangerous log-clearing event in the environment, because the DC's log is the record of every authentication in the network.
- **Why it matters:** Clearing the DC's log destroys the evidence of everything that happened before it — and it happens right before, or right after, the attacker's main action.
- **Log source & key fields:** Security event 1102 (the audit log was cleared) on a domain controller. Fields: the account that cleared it. **Note:** event 1102 is written *after* the log is cleared, so it survives if logs are forwarded in real time — another reason to forward DC logs immediately.
- **MITRE ATT&CK:** T1685.005 — Indicator Removal: Clear Windows Event Logs.
- **False positives:** Legitimate log maintenance by administrators. On a domain controller, there is almost no legitimate reason to clear the Security log — treat it as high severity by default.

## 14. New domain controller promoted

- **Detects:** A machine being promoted to a domain controller — a major, rare event that gives the machine full access to the directory.
- **Why it matters:** A rogue DC is the DCShadow attack (rule 4). Even a legitimate promotion deserves an alert, because it changes the security boundary of the whole domain.
- **Log source & key fields:** Directory Service event log: event 4929 (a directory service replica was added) and the promotion events in the system log. Fields: the machine promoted, the actor, the source.
- **MITRE ATT&CK:** T1207 — Rogue Domain Controller.
- **False positives:** Planned DC builds during infrastructure projects. Require a change ticket and a named project; anything else is an incident.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Kerberoasting - RC4 Service Ticket Burst
logsource: {product: windows, service: security}
detection:
  tgs: {EventID: 4769, TicketEncryptionType: '0x17'}  # RC4
  condition: tgs | count() by TargetUserName > 10 in 10m
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
