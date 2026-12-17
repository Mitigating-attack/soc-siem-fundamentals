# L1 SOC Analyst Interview Guide: 24 Questions, Spoken Answers, One Checklist

**The Blue Team Files**

**24 questions. 3 blocks. One checklist.**

When you finish this guide, you should be able to answer the 24 L1 questions interviewers ask most, out loud, in 60–90 seconds each. You should also be able to read a Windows logon event, a firewall line and an email header, say what L1 does next and when to escalate, and get past the follow-up traps where most candidates lose marks.

Blocks: **1. SOC Fundamentals & Triage (Q1–Q8) · 2. SIEM & Log Analysis (Q9–Q16) · 3. Network & Email Security (Q17–Q24).**

---

## How to Use This Guide

1. **Attempt first.** Cover the answer and say your own version aloud, then compare.
2. **Speak the "Say this" answer** in 60–90 seconds. Memorise the order and the numbers, not every word.
3. **Drill the follow-up traps.** This is where interviewers separate rehearsed candidates from real analysts.
4. **Lab it.** Reproduce each worked example: a free SIEM, a Windows VM with Sysmon and auditing enabled, a sample PCAP, a saved `.eml`.

### The D-E-A answer framework (Define → Example → SOC Action)

| Step | What you say | Password-spraying example |
|---|---|---|
| **Define** | One precise sentence | "Password spraying is trying one or a few common passwords against many accounts, so no single account hits the lockout threshold." |
| **Example** | One concrete detail: Event ID, field, number | "I'd see 4625 events from 203.0.113.45 against 40 different usernames in 10 minutes, one or two attempts each, with SubStatus 0xC000006A for real users and 0xC0000064 for names that don't exist." |
| **SOC Action** | What you do next, and when you escalate | "I'd check for any 4624 from that source after the failures. If there is one, I'd escalate to L2, recommend a reset and session revocation for that account, and request a source block per the runbook." |

Use D-E-A for concept questions. For scenario questions, use a **timeline**: what happened, in what order, what you checked, what you escalated.

> **Note:** All IPs (192.0.2.x, 198.51.100.x, 203.0.113.x), domains (example.com, *.test), usernames and hashes are **synthetic**. Internal hosts use private 10.x addresses. Every threshold marked **RECOMMENDED** is a starting point only, to be tuned to your environment's baseline.

---

## Block 1: SOC Fundamentals & Triage

### Q1. What does a SOC do, and how do L1, L2 and L3 roles differ?

**Say this (60-90 seconds):**
"A Security Operations Center monitors, detects, investigates and responds to threats around the clock, using people, process and technology: SIEM, EDR, often SOAR, and ticketing. As L1, I own the alert queue. I triage, validate against raw logs, enrich with context, close false positives with a documented reason, and escalate likely incidents within the SLA. L2 investigates deeper: they correlate across sources, scope impact, carry out containment and recommend remediation. L3, meaning hunters, incident responders and detection engineers, handles complex incidents, proactive hunting, malware analysis and building detections. For example, if I confirm 120 failed logons followed by a success, I escalate with that evidence, and L2 investigates what the account did next. The key L1 skill is knowing where my authority ends."

**Explanation:**
- Interviewers are testing your sense of the **escalation boundary**. Over-reaching is a risk, and escalating everything isn't triage.
- Real SOCs run on runbooks, an **authority matrix** (who may take which action) and SLAs. An MSSP adds per-client runbooks and contacts.

**Worked example:**
```
Alert:  Multiple failed logons – j.rao – Medium
Raw:    4625 x 120 from 10.20.4.31 (09:12–09:19), then 4624 LogonType=3 at 09:19:44
L1:     Sequence confirmed; 10.20.4.31 = WS-0451 (j.rao's laptop) → escalated 09:31
```

**SOC action:** Close only what you can prove benign. Escalate success-after-failure, execution, privilege change or data movement, with evidence attached.

**Follow-up trap:** *"Should L1 isolate a host?"*
"It depends on the runbook and authority matrix. Some SOCs allow L1 EDR isolation for defined critical cases. Otherwise I escalate immediately." A confident "yes" is wrong.

**One-line revision:** L1 triages and escalates, L2 investigates and contains, L3 hunts and engineers.

---

### Q2. Explain the difference between an event, an alert and an incident.

**Say this (60-90 seconds):**
"An event is any observable occurrence, such as a successful logon (4624) or a firewall connection record. An alert is a notification raised when an event or pattern matches a detection rule, for example 15 failed logons for one account in 5 minutes. An incident is a confirmed or highly likely violation of security policy that threatens confidentiality, integrity or availability. For example, after that brute-force alert I find a successful logon and the account starts touching systems it never uses. It's a funnel: millions of events, hundreds of alerts, a handful of incidents. Most events never become alerts, and most alerts shouldn't become incidents. My job is to make that funnel accurate."

**Explanation:**
- Mixing these terms up signals weak fundamentals, and in a ticket it can trigger notification processes too early.
- An **incident is not automatically a breach**. A breach means confirmed unauthorised access to, or disclosure of, data.

**Worked example:**
```
Event:    4625 TargetUserName=p.menon IpAddress=198.51.100.23 10:02:11
Alert:    15 x 4625 for p.menon in 5 min → rule fired
Incident: 4624 for p.menon from same IP 10:05:40; mailbox export 10:09 → Severity High
```

**SOC action:** Treat the alert as a hypothesis. Upgrade it to an incident only with evidence, and record which evidence justified the upgrade.

**Follow-up trap:** *"Is every incident a breach?"*
No. A breach specifically involves confirmed unauthorised access to, or disclosure of, data. A blocked malware execution or a DDoS is an incident, not a breach.

**One-line revision:** Event = something happened. Alert = a rule matched. Incident = a confirmed policy violation. Breach = data was accessed or disclosed.

---

### Q3. Define true positive, false positive, true negative and false negative. Which is most dangerous?

**Say this (60-90 seconds):**
"A true positive is an alert on real malicious activity. A false positive is an alert on benign activity, like an admin's legitimate PsExec use. A true negative is no alert on benign activity. A false negative is no alert on real malicious activity. False negatives are the most dangerous, because the attack goes unseen. False positives are the most operationally costly, because they cause alert fatigue, and fatigued analysts miss true positives. So the two are linked. I'd also mention the benign true positive: the rule worked correctly, but the activity was authorised, like a scheduled red-team test. I close that differently from a false positive, because the rule doesn't need tuning."

**Explanation:**
- Closing a benign TP as an FP makes a working rule look broken, and someone may tune it away.
- You can't see false negatives in the queue. You find them through hunting, attack simulation and post-incident reviews.

**Worked example:**
| Scenario | Classification |
|---|---|
| PsExec from jump host under change ticket CHG-4471 | Benign true positive |
| "Suspicious PowerShell" on a signed daily inventory script, 3,000 hosts | False positive (tune) |
| WMI lateral movement, no rule, found in a hunt 9 days later | False negative |

**SOC action:** Close with the correct classification and reason. Send repeat FPs to the tuning owner, and record the authorisation reference for benign TPs.

**Follow-up trap:** *"How would you know you have false negatives?"*
Through threat hunting, purple-team/attack simulation, and post-incident reviews of what was missed.

**One-line revision:** FN = most dangerous, FP = most costly. Benign TP = rule correct, activity authorised.

---

### Q4. Walk me through how you triage an alert.

**Say this (60-90 seconds):**
"Five steps. First, read the alert: which rule fired, on which host and user, when, and at what severity. Second, validate it in the raw logs, to rule out a parsing error or rule bug. Third, enrich it: IP, domain and hash reputation, asset criticality (domain controller or test VM?), user role, and recent alerts for the same entity. Fourth, scope it. I use a RECOMMENDED starting window of plus or minus 30 minutes, widened as needed, to look for related logons, processes and outbound connections. Fifth, decide and document. I either close it as a false positive with a written reason, or escalate with the facts, the evidence and a recommended action."

**Explanation:**
- "I'd check VirusTotal" is the weakest answer. Reputation is one input, not a verdict.
- **Validate before you enrich.** Misparsed fields and timezone shifts cause many bogus alerts. A good closure note says what fired, what you checked, what you found and why it's benign.

**Worked example:**
```
Alert:    Rare outbound – FIN-LT-112 → 203.0.113.77:443 – 11:40 IST
Validate: Firewall allow 11:40:03, 4.1 KB out
Enrich:   Destination first seen today; 1 of ~5,000 hosts; Finance asset
Scope:    11:38 Sysmon 1: WINWORD.EXE → powershell.exe -nop -w hidden -enc ...
Decide:   Escalate – likely macro execution + C2
```

**SOC action:** Escalate on execution, success after suspicious activity, privilege change, or rare outbound destinations. Close only with a documented benign explanation.

**Follow-up trap:** *"The hash is clean on reputation sites. Do you close it?"*
No. No reputation isn't proof of safety, because new or custom malware has no history. Judge by behaviour, parent, path, signer and prevalence.

**One-line revision:** Read → Validate → Enrich → Scope → Decide and document.

---

### Q5. How do you prioritise alerts when 50 are in the queue?

**Say this (60-90 seconds):**
"Not by arrival time. I prioritise by severity times asset criticality times confidence. A medium alert on a domain controller outranks a high alert on an isolated lab machine. Next, I look for signs of progression: success after failures, execution, lateral movement, privilege change or exfiltration. Those go to the top. Then I group related alerts, because ten alerts on one host may be a single incident. I follow the SOC's SLA matrix. A RECOMMENDED example is acknowledging critical alerts in 15 minutes and high in 30, though it varies by contract. If two criticals arrive at once, I tell the shift lead immediately rather than silently letting one wait."

**Explanation:**
- Severity is what the rule says, criticality is what the asset means to the business, and confidence is how likely the alert is to be real. Combining them stops you chasing noisy high-severity rules.
- Grouping by entity cuts duplicate work and shows the attack chain.

**Worked example:**
| Alert | Asset | Signal | Order |
|---|---|---|---|
| 4720 + 4728 (new account into Domain Admins) | DC01 | Privilege change | **1** |
| 4625 × 22 then 4624, v.iyer | VPN gateway | Success after failures | **2** |
| 6 alerts on WS-0451 (macro, PowerShell, rare DNS) | Finance laptop | Execution chain | **3** (one case) |
| Malware quarantined | LAB-VM-07 | Blocked | 4 |
| Port scan from 198.51.100.23, denied | Perimeter | No follow-on | 5 |

**SOC action:** Re-sort the queue by risk, group by entity, and alert the shift lead as soon as critical SLAs are at risk.

**Follow-up trap:** *"What if two critical alerts arrive simultaneously?"*
Escalate or notify the shift lead immediately rather than silently working one while the other waits.

**One-line revision:** Severity × criticality × confidence. Progression first. Group by entity.

---

### Q6. Explain the CIA triad with a SOC example for each.

**Say this (60-90 seconds):**
"Confidentiality means only authorised people can access data. A SOC example is detecting 2 GB of customer records uploaded to personal cloud storage. Integrity means data isn't altered without authorisation. Examples are an unexpected change to a payroll bank-account field, or the Security log being cleared, Event ID 1102, which damages the integrity of our evidence. Availability means systems are accessible when needed. Examples are ransomware encrypting a file server, or a DDoS on a payment gateway. Many frameworks add authenticity and non-repudiation, and logging supports both directly. When I triage, I ask which pillar is under threat, because that shapes severity and who needs to know."

**Explanation:**
- The interviewer is testing whether you can connect theory to detections, not whether you can recite definitions.
- Log tampering is an **integrity** problem that candidates often overlook.

**Worked example:**
| Pillar | Synthetic detection |
|---|---|
| Confidentiality | Proxy: 10.30.2.40 → `storage.example.test`, 2.1 GB, 22:10–22:45 |
| Integrity | FS02: 1102 at 03:12 by `svc_deploy`, no change ticket |
| Availability | EDR: 1,800 files renamed `.locked` on FS01 in 4 minutes |

**SOC action:** State the affected pillar in your escalation note so L2 and management know immediately what kind of impact to expect.

**Follow-up trap:** *"Which CIA element does ransomware hit?"*
Availability primarily, but modern double extortion (steal, then encrypt) also hits confidentiality.

**One-line revision:** C = who can see it, I = who can change it, A = can we use it.

---

### Q7. What is the difference between an IOC and an IOA? Explain the Pyramid of Pain.

**Say this (60-90 seconds):**
"An Indicator of Compromise is forensic evidence that something malicious happened: a hash, an IP, a domain. An Indicator of Attack describes attacker behaviour in progress, like an Office application spawning PowerShell with an encoded command. The Pyramid of Pain ranks indicators by how hard they are for an attacker to change: hash values are trivial, then IP addresses, domain names, network and host artefacts, tools, and at the top, TTPs. If we only block hashes and IPs, the attacker recompiles or switches servers. If we detect behaviour, they have to change how they operate. So IOCs are for fast blocking and retro-hunting, and behaviour-based detections are what last."

**Explanation:**
- Bottom to top: **hashes → IPs → domains → network/host artefacts → tools → TTPs**.
- IOCs expire quickly but are cheap and excellent for **scoping** ("who else contacted this IP?").

**Worked example:**
```
IOC: SHA-256 9f2c...e1a4 ; C2 198.51.100.9 ; update-example[.]test
IOA: Sysmon 1 ParentImage=WINWORD.EXE  Image=powershell.exe  CommandLine=-nop -w hidden -enc JABj...
Next week the attacker swaps hash and IP → IOC rule misses, IOA rule still fires.
```

**SOC action:** Sweep the SIEM for IOCs across the retention window. Send behaviour patterns you keep seeing to detection engineering as IOA rule candidates.

**Follow-up trap:** *"So are IOCs useless?"*
No. They're cheap, fast and useful for scoping and retro-hunting, but they expire quickly.

**One-line revision:** An IOC says it happened, an IOA says it's happening. Detect TTPs, because they hurt the attacker most.

---

### Q8. Which SOC metrics do you know, and what is alert fatigue?

**Say this (60-90 seconds):**
"The core ones are MTTD, mean time to detect; MTTA, mean time to acknowledge; and MTTR, mean time to respond or resolve. I'd add false-positive rate per rule, SLA compliance percentage, and escalation accuracy, meaning how many of my escalations L2 confirms. If a rule fires 400 times a week with 396 false positives, that's a 99 percent FP rate and it needs tuning. Alert fatigue is when analysts are buried in low-value alerts, become desensitised, start skimming and miss real threats. You fight it with tuning, suppressing verified known-good patterns, SOAR enrichment and proper severity calibration."

**Explanation:**
- **Escalation accuracy** is the L1 metric that measures your own triage quality.
- Metrics drive behaviour. Rewarding tickets closed per hour lowers MTTR and raises missed incidents.

**Worked example:**
| Rule | Alerts/week | TPs | FP rate | Verdict |
|---|---|---|---|---|
| "Any PowerShell execution" | 400 | 4 | 99% | Tune urgently |
| "4720 + 4728 within 10 min" | 3 | 2 | 33% | Keep, high value |

**SOC action:** Give tuning feedback with evidence ("380 FPs share signed binary X running as account Y"), not just "this rule is noisy".

**Follow-up trap:** *"Is a low MTTR always good?"*
Not if it comes from closing tickets prematurely. Speed without accuracy is a bad metric.

**One-line revision:** MTTD, MTTA, MTTR, plus FP rate and escalation accuracy. Fatigue makes analysts miss real threats.

---

## Block 2: SIEM & Log Analysis (incl. Windows Event IDs)

### Q9. What is a SIEM and how does it work end-to-end?

**Say this (60-90 seconds):**
"A SIEM, Security Information and Event Management system, centralises logs and turns them into detections. The pipeline is: collection, through agents, syslog and API connectors; parsing and normalisation, mapping different formats to common fields like `src_ip` and `user`; enrichment with GeoIP, asset and identity context, and threat intel; correlation and detection, using rules, thresholds and analytics; alerting and case management; and retention and search for investigations and compliance. For example, it can correlate a VPN login from 203.0.113.50 with an endpoint process alert on the same user's laptop within 10 minutes. In India, the CERT-In directions from April 2022 require ICT system logs to be kept for 180 days within Indian jurisdiction, which affects retention planning."

**Explanation:**
- **Detection quality depends on data quality.** When a parser breaks, rules don't error. They silently stop matching.
- Monitoring log-source health (alerting when a source goes quiet) is one of the most neglected SIEM controls.

**Worked example:**
```
Raw:        "user=k.das src=203.0.113.50 action=login result=success"   (VPN syslog)
Normalised: user=k.das src_ip=203.0.113.50 event_type=auth_success
Enriched:   unexpected country, hosting ASN, dept=Finance
Correlated: +8 min EDR on LT-K-DAS: rundll32.exe from %TEMP% → alert High
```

**SOC action:** If a source goes quiet or fields look wrong (empty `user`, timestamps hours off), raise a log-source health ticket and treat it as a detection gap.

**Follow-up trap:** *"An expected alert never fired. What do you check?"*
Log-source health: is the source still sending, has parsing broken, has a field name changed?

**One-line revision:** Collect → Normalise → Enrich → Correlate → Alert → Retain. CERT-In: 180 days of logs, in India.

---

### Q10. Name the key Windows Security Event IDs for authentication.

**Say this (60-90 seconds):**
"4624 is a successful logon and 4625 a failed logon. 4634 and 4647 are logoffs, with 4647 user-initiated. 4648 is a logon with explicit credentials, like `runas`. 4672 means special privileges were assigned to a new logon, so an admin-equivalent session. 4740 is an account lockout. For Kerberos: 4768 is a TGT request, 4769 a service ticket request, and 4771 a pre-authentication failure. 4776 is NTLM credential validation. A pattern I watch for: thirty 4625s, then a 4624 and a 4672 for the same account. That's a likely successful brute force on a privileged account. I correlate on the Logon ID field to tie later events back to that session."

**Explanation:**
- **Logon ID** (`TargetLogonId` in 4624) links a logon to everything done in that session: 4672, 4688, logoff.
- 4768/4769/4771 are on **domain controllers**. 4776 is logged where NTLM is validated: the DC for domain accounts, the local machine for local accounts.

**Worked example:**
```
DC01 – adm.s.kulkarni
02:41–02:43  4625 x 30  IpAddress=10.20.9.77  SubStatus=0xC000006A
02:43:58     4624  LogonType=3  IpAddress=10.20.9.77  TargetLogonId=0x3E7A91
02:43:58     4672  SubjectLogonId=0x3E7A91 (SeDebugPrivilege …)
```

**SOC action:** Escalate a success after failures on a privileged account as high priority, and include the Logon ID so L2 can pivot.

**Follow-up trap:** *"Where do 4768/4769 get logged: the workstation or the DC?"*
On the **domain controller**.

**One-line revision:** 4624 ok, 4625 fail, 4672 admin, 4740 lockout, 4768 TGT, 4769 service ticket, 4771 pre-auth fail, 4776 NTLM.

---

### Q11. Explain Windows logon types and which ones are suspicious in context.

**Say this (60-90 seconds):**
"The logon type in a 4624 or 4625 tells you how the logon happened. Type 2 is interactive at the keyboard, 3 is network (SMB, mapped drives), 4 is batch (scheduled tasks), 5 is service, 7 is unlock, 8 is NetworkCleartext (credentials sent in clear, such as IIS basic auth), 9 is NewCredentials (`runas /netonly`), 10 is RemoteInteractive (RDP), and 11 is CachedInteractive. Suspicion depends on context. Type 10 to a server from a workstation that never uses RDP is worth checking. Type 3 with NTLM from many hosts can indicate lateral movement. Type 9 with logon process `seclogo` can be a pass-the-hash indicator. Type 8 means credentials are crossing the network in cleartext."

**Explanation:**
- Read **LogonType + AuthenticationPackageName + IpAddress + WorkstationName** together. That's what reading a 4624 in depth means.
- **Baseline first.** Type 3 on a file server is normal. Type 9/`seclogo` also comes from legitimate `runas /netonly`, so verify.

**Worked example:**
```
APP-SRV-03  4624 LogonType=10  IpAddress=10.20.4.31 (WS-0451)  r.nair (HR)
Baseline: WS-0451 has 0 RDP sessions in 30 days
WS-0612/0613/0618  4624 LogonType=3  NTLM  from 10.20.4.31  within 6 min
→ First-time RDP + NTLM fan-out = possible lateral movement
```

**SOC action:** Escalate first-time RDP to servers, workstation-to-workstation NTLM fan-out, and unexpected Type 8. Record the logon type in the ticket.

**Follow-up trap:** *"Type 3 logons on a file server: are they suspicious?"*
No. They're normal, so baseline them first and investigate the outliers.

**One-line revision:** 2 keyboard, 3 network, 4 batch, 5 service, 7 unlock, 8 cleartext, 9 runas /netonly, 10 RDP, 11 cached.

---

### Q12. How do you distinguish brute force from password spraying in logs?

**Say this (60-90 seconds):**
"Brute force is many passwords against one account: many 4625s for one username, typically SubStatus 0xC000006A, bad password, often ending in a 4740 lockout. Password spraying is one or a few passwords against many accounts: 4625s across many distinct usernames from one source, with few attempts per account to stay under the lockout threshold. SubStatus 0xC0000064, username does not exist, suggests the attacker is using a guessed user list. My RECOMMENDED starting thresholds are 10 or more failures for one account in 5 minutes for brute force, and 15 or more distinct accounts failing from one source in 10 minutes for spraying. Either way, I check for a later 4624 from the same source. In MITRE terms that's T1110.001 versus T1110.003."

**Explanation:**
- The difference is **what you group by**: count failures per account for brute force, count distinct accounts per source for spraying.
- Other SubStatus codes: **0xC0000234** locked out, **0xC0000072** disabled. Spraying avoids 4740s, so a lockout-only rule misses it.

**Worked example:**
```
Brute force: 4625 x 47  a.joshi  198.51.100.23  10:00–10:04  0xC000006A → 4740 at 10:04:12
Spraying:    4625 from 203.0.113.45, 10:00–10:09, 41 distinct users, 1–2 each
             33 x 0xC000006A, 8 x 0xC0000064
             10:11:30  4624 m.shetty from 203.0.113.45  ← compromise
```

**SOC action:** If there's no success, document it and request a source block per the runbook. If there's any 4624 from the source, escalate immediately and recommend a reset and session revocation for each hit account.

**Follow-up trap:** *"The source IP is your own VPN concentrator. Now what?"*
Pivot to the VPN logs to find the real client IP behind it.

**One-line revision:** Brute force = one account, many passwords, lockouts. Spraying = many accounts, few passwords, no lockouts.

---

### Q13. What is Event ID 4688, and how does it compare with Sysmon Event ID 1?

**Say this (60-90 seconds):**
"4688 records process creation in the Windows Security log: the new process name, the creator process and the command line, but the command line appears only if 'Include command line in process creation events' is enabled via Group Policy. Sysmon Event ID 1 also logs process creation, with richer fields: file hashes, parent command line, process GUIDs and integrity level. For example, Sysmon 1 showing ParentImage WINWORD.EXE, Image powershell.exe and a command line of `powershell -nop -w hidden -enc JABj...` is a classic malicious-macro chain. Without command-line logging, I'd see only that PowerShell started, not what it ran. Sysmon also gives Event ID 3 for network connections and 22 for DNS queries."

**Explanation:**
- This tests your awareness of **logging gaps**. "We had no command line" is a common reason investigations stall.
- Sysmon **ProcessGuid** survives PID reuse, which makes process trees reliable. **Hashes** let you sweep the estate without touching the file.

**Worked example:**
```
4688 (cmd-line auditing off): NewProcessName=...\powershell.exe  ParentProcessName=...\WINWORD.EXE  CommandLine=(empty)
Sysmon 1:  ParentImage=...\WINWORD.EXE  Image=...\powershell.exe
           CommandLine=powershell -nop -w hidden -enc JABjAGwA...  Hashes=SHA256=4d1a...9c3e
Sysmon 3 (+4 s): powershell.exe → 198.51.100.9:443
```

**SOC action:** Escalate Office applications spawning script interpreters with hidden or encoded flags. Note missing command-line logging in the ticket as a gap.

**Follow-up trap:** *"Which Sysmon IDs cover network connections and DNS?"*
**Event ID 3** (network connection) and **Event ID 22** (DNS query).

**One-line revision:** 4688 = process creation (command line only if the GPO enables it). Sysmon 1 adds hashes and GUIDs. 3 = network, 22 = DNS.

---

### Q14. Which Event IDs indicate persistence, privilege change or anti-forensics?

**Say this (60-90 seconds):**
"4720 is a user account created. 4732 is a member added to a security-enabled local group, like local Administrators. 4728 and 4756 are additions to global and universal groups. Domain Admins is global, so 4728. 4698 is a scheduled task created. A new service appears as 7045 in the System log or 4697 in the Security log. 1102 means the Security audit log was cleared, 104 the System log was cleared, and 4719 the audit policy was changed. A sequence like 4720 then 4728, a new account added to Domain Admins at 2:13 AM by a non-IAM account, is high priority. I'd almost always investigate a 1102 on a server, because legitimate log clearing is rare and should be change-controlled."

**Explanation:**
- These are the events attackers generate **after** initial access: staying in, gaining privilege, hiding.
- Group scope decides the ID: Domain Admins (global) = 4728, Enterprise Admins (universal) = 4756, local Administrators = 4732. 1102 records **who** cleared the log.

**Worked example:**
```
DC01 02:13:07  4720  svc_bkp2 created          Subject: t.verma (Helpdesk)
DC01 02:13:40  4728  svc_bkp2 → Domain Admins  Subject: t.verma
FS02 02:31:15  7045  Service "WinUpdSvc"  ImagePath=C:\ProgramData\u.exe
FS02 02:36:02  1102  Log cleared  Subject: svc_bkp2   (no change ticket)
```

**SOC action:** Escalate high or critical at once. Verify with the IAM/AD team through a trusted channel, and pass L2 the subject account, source host and Logon ID.

**Follow-up trap:** *"If the attacker cleared the log, how do you investigate?"*
Use the SIEM copies (logs already forwarded), EDR telemetry, and the 1102 event itself, which records who cleared it.

**One-line revision:** 4720 user, 4728/4732/4756 group add, 4698 task, 7045/4697 service, 1102/104 log cleared, 4719 audit policy.

---

### Q15. How would you detect Kerberoasting and AS-REP roasting?

**Say this (60-90 seconds):**
"Kerberoasting, T1558.003, is when an attacker requests service tickets for accounts with SPNs and cracks them offline. I look for 4769 events with Ticket Encryption Type 0x17, RC4-HMAC, in an environment that normally uses AES, 0x11 or 0x12, especially one user requesting tickets for many SPNs in a short time. My RECOMMENDED starting threshold is 10 or more distinct services in 5 minutes from one account. AS-REP roasting, T1558.004, targets accounts with 'Do not require Kerberos pre-authentication' set. The signal is 4768 with Pre-Authentication Type 0. Remediation is long random service-account passwords or gMSA, enforcing AES, and removing the no-pre-auth flag."

**Explanation:**
- Both produce **normal-looking ticket requests**. The cracking happens offline, so the request is the only signal you get.
- Some legacy apps really do use RC4, so baseline which services do. Service accounts are prime targets: old passwords and high privilege.

**Worked example:**
```
DC01 14:20–14:22  4769 x 23  TargetUserName=d.kapoor  IpAddress=::ffff:10.20.6.14
     23 distinct ServiceName values  TicketEncryptionType=0x17
     Baseline: d.kapoor ~3 services/day, all 0x12
DC01 14:30:11  4768  TargetUserName=svc_legacyapp  PreAuthType=0  same IP
```

**SOC action:** Escalate high. Give L2 the requesting account and host, plus the targeted service accounts so their passwords can be reset in priority order.

**Follow-up trap:** *"Why can't the DC block the cracking?"*
Cracking happens **offline** on the attacker's machine, so the only signal is the ticket request.

**One-line revision:** Kerberoasting = 4769 + 0x17 + many SPNs. AS-REP roasting = 4768 + PreAuthType 0.

---

### Q16. Write the logic for a "successful logon after multiple failures" detection.

**Say this (60-90 seconds):**
"I take Event IDs 4625 and 4624 and group them by target username and source IP over a 10-minute window. The rule fires when there are 10 or more failures and at least one success, and the success comes after the failures. Ten in ten minutes is a RECOMMENDED starting threshold. I'd exclude known service accounts with documented misconfigurations, but never whole subnets blindly. On Linux the sources are `/var/log/auth.log` on Debian or Ubuntu and `/var/log/secure` on RHEL: repeated 'Failed password' lines followed by 'Accepted password' for the same user and IP. I'd also add a user-centric variant that ignores source IP, to catch distributed attacks."

**Explanation:**
- Interviewers want logic, not syntax. Correct pseudo-code beats wrong vendor syntax.
- **Order matters.** A success after the failures is the signal. Exclusions should be narrow, documented and owned.

**Worked example:**
```
EventID IN (4625, 4624)
| group by TargetUserName, IpAddress, window = 10 min
| where count(EventID=4625) >= 10 AND count(EventID=4624) >= 1
| where first 4624 timestamp > last 4625 timestamp in the sequence
```
```
/var/log/auth.log on web01.example.test
Dec 14 03:12:01 sshd[2211]: Failed password for deploy from 198.51.100.23 port 51122 ssh2   (x14 to 03:16)
Dec 14 03:16:44 sshd[2290]: Accepted password for deploy from 198.51.100.23 port 51307 ssh2
```

**SOC action:** Confirm the sequence in raw logs, check what the session did, and escalate. An external source succeeding on SSH or RDP is high priority.

**Follow-up trap:** *"What about failures from IP A and success from IP B?"*
That's a distributed attack. Add a user-centric variant that ignores source IP.

**One-line revision:** ≥10 fails then a success, same user + IP, in 10 min (RECOMMENDED). Add a user-only variant.

---

## Block 3: Network & Email Security

### Q17. Explain the TCP three-way handshake and how a SYN scan appears in logs.

**Say this (60-90 seconds):**
"A normal TCP connection is SYN, then SYN-ACK, then ACK, and then data flows. In a SYN or half-open scan, the scanner sends a SYN. Open ports reply SYN-ACK and closed ports reply RST. The scanner then sends a RST instead of completing the handshake. In firewall or NetFlow logs, that looks like one source hitting many ports or hosts with very short, zero-payload connections. For example, 198.51.100.23 touching 1,000 ports on 10.10.5.20 in 60 seconds. A vertical scan is many ports on one host. A horizontal scan is one port, like 445, across many hosts, which internally can indicate worm-like propagation."

**Explanation:**
- External scans are constant and usually low priority unless the same source follows up with a successful connection or an exploit attempt.
- **Internal** scanning from anything other than an authorised scanner should be treated as a possible compromise.

**Worked example:**
```
External: src=198.51.100.23 dst=10.10.5.20 dport=1,000 distinct  60 s  bytes=0  deny
Internal: src=10.20.7.55 (WS-0733) → 10.20.7.1–254 dport=445  90 s  flags S/R  <1 s each
Asset DB: 10.20.7.55 is not a registered scanner
```

**SOC action:** Document external scans and check for follow-on traffic. Escalate an internal 445 sweep from a non-scanner immediately.

**Follow-up trap:** *"An internal host is scanning port 445 across the subnet. Is it external or internal risk?"*
Internal: treat it as possible compromise or lateral movement until proven to be an authorised scanner.

**One-line revision:** SYN → SYN-ACK → ACK. A SYN scan answers with RST. Vertical = many ports, horizontal = many hosts.

---

### Q18. Which ports should a SOC analyst know, and which are risky if exposed?

**Say this (60-90 seconds):**
"22 SSH, 25 SMTP, 53 DNS, 80 and 443 HTTP and HTTPS, 88 Kerberos, 135 RPC, 139 and 445 NetBIOS and SMB, 389 and 636 LDAP and LDAPS, 1433 MSSQL, 3306 MySQL, 3389 RDP, and 5985 and 5986 WinRM over HTTP and HTTPS. RDP, SMB and database ports exposed to the internet are high risk, because they're frequent ransomware entry points through brute force or exploits. Internally, unusual 445 or 5985 traffic between workstations, rather than workstation to server, can indicate lateral movement. And attackers often use 443 for C2 because it blends in. A port is a convention, not a guarantee."

**Explanation:**
- Knowing the ports lets you read firewall and proxy logs at a glance. **Direction** matters as much as the number.
- Verify the real protocol with protocol inspection, certificate details or JA3/JA4 fingerprints.

**Worked example:**
| Log line | Read |
|---|---|
| `203.0.113.88 → 192.0.2.15:3389 allow` | Internet-exposed RDP: escalate |
| `10.20.4.31 → 10.20.4.67:445` (WS → WS) | Possible lateral movement |
| `198.51.100.23 → 192.0.2.20:1433 allow` | Exposed database: escalate |
| `→ 203.0.113.77:443`, no TLS handshake, fixed 512-byte packets | Non-TLS on 443: suspicious |

**SOC action:** Escalate internet-allowed 3389, 445 or database traffic as an exposure. Flag workstation-to-workstation 445/5985 for review.

**Follow-up trap:** *"Does traffic on port 443 mean it's HTTPS?"*
No. A port is a convention, not a guarantee. Check protocol inspection, JA3/JA4 fingerprints, or certificate details.

**One-line revision:** Never expose RDP, SMB or databases. Watch WS→WS 445/5985. A port isn't proof of protocol.

---

### Q19. How do you detect DNS tunnelling and DGA domains?

**Say this (60-90 seconds):**
"DNS tunnelling encodes data in DNS queries and responses to exfiltrate data or run C2. The indicators are unusually long subdomains (my RECOMMENDED flag is a label over 50 characters), high-entropy strings, high volumes of TXT or NULL queries, and many unique subdomains under one parent domain, for example 3,000 queries an hour from one host to random subdomains of `data.example.test`. DGA malware generates many random-looking domains, and most return NXDOMAIN, so the signal is one host with a high NXDOMAIN rate to random strings. My RECOMMENDED flag is more than 50 NXDOMAIN in 10 minutes. The response is to isolate the host, sinkhole or block the domain, and find the parent process via Sysmon Event 22."

**Explanation:**
- **Tunnelling = length + volume + uniqueness under one parent. DGA = failed lookups across many random domains.**
- Resolver logs give you the client IP. Sysmon 22 gives you the **process** (`Image`). Allowlist verified CDN and security-product names that look random.

**Worked example:**
```
10.30.4.19, 13:00–14:00: 3,112 TXT queries, 3,108 unique, e.g.
  c2Vjb25kIGNodW5rIG9mIHRoZSBmaWxlIGJlaW5nIHN0b2xlbg9a1k.data.example.test  (53-char label)
10.30.4.22, 09:00–09:10: 71 NXDOMAIN – kq3vzt8xwpl.test, p0aj2mh7rrd.test …
Sysmon 22: Image=C:\Users\Public\svch0st.exe
```

**SOC action:** Escalate with the host, the domain or DGA samples, and the process. Recommend a sinkhole/block and isolation per the runbook.

**Follow-up trap:** *"Can you detect this if clients use DNS-over-HTTPS?"*
It's much harder. Organisations should force internal resolvers and block or allowlist DoH endpoints.

**One-line revision:** Tunnelling = long, high-entropy, unique subdomains, TXT-heavy. DGA = lots of NXDOMAIN to random names.

---

### Q20. How would you identify C2 beaconing in proxy or firewall logs?

**Say this (60-90 seconds):**
"Beaconing is malware periodically checking in with its C2 server. Its signature is regular intervals, consistent request and response sizes, and long duration. For example, a host connecting to 203.0.113.77 every 60 seconds, with about 5 seconds of jitter either way and roughly 512-byte requests, for 18 hours. I group by source–destination pair, calculate the interval between connections, and flag pairs with low standard deviation. A RECOMMENDED starting point is 50 or more connections in 24 hours with interval deviation under 10 percent of the mean. Then I enrich the destination: domain age, reputation and rarity. A destination contacted by one host out of 5,000 is far more suspicious than one everybody uses."

**Explanation:**
- **Jitter** is added to evade simple interval rules. Measuring deviation relative to the mean still catches most of it.
- **Prevalence** is one of the cheapest, strongest enrichments. Many legitimate agents beacon too, so confirm the process with EDR.

**Worked example:**
```
10.30.2.112 → 203.0.113.77 (cdn-update.example.test), 18 h
1,079 connections  mean 60.1 s  std dev 3.2 s (5.3%)  bytes out 508–516
Domain age 6 days  prevalence 1/5,000
EDR: C:\Users\Public\Libraries\upd.exe (unsigned), parent explorer.exe
```

**SOC action:** Escalate with the timing statistics, prevalence and process. Sweep for other hosts contacting the same destination.

**Follow-up trap:** *"Windows Update also beacons regularly. How do you avoid FPs?"*
Use prevalence and known-good allowlists, and verify the process making the connection through EDR.

**One-line revision:** Beacon = regular interval + consistent size + long duration + rare destination.

---

### Q21. Differentiate firewall, IDS, IPS and WAF.

**Say this (60-90 seconds):**
"A firewall allows or blocks traffic based on rules: IP, port and protocol, and on next-gen firewalls also application and user. An IDS inspects traffic and alerts on suspicious patterns but doesn't block. It's usually deployed out-of-band on a SPAN port or TAP. An IPS sits inline and can block in real time, so a false positive can disrupt the business. A WAF protects web applications at Layer 7 against attacks like SQL injection (`' OR 1=1--`), XSS and path traversal. Detection is either signature-based, matching known patterns, or anomaly-based, flagging deviation from a baseline. I need to know which device produced an alert, because that tells me what it could see and whether the traffic was actually blocked."

**Explanation:**
- **Alerted is not blocked.** An IDS alert means the traffic got through. Always check the action field.
- Without **TLS inspection**, none of these can see inside encrypted traffic, only metadata.

**Worked example:**
```
WAF 14:02:11 198.51.100.61 GET /products?id=1'%20OR%201=1--   SQLi        BLOCK
WAF 14:03:02 198.51.100.61 GET /../../etc/passwd                PathTrav    DETECT_ONLY
Web 14:03:02 GET /../../etc/passwd → HTTP 200, 1,842 bytes   ← escalate
```

**SOC action:** Check the action (blocked, allowed or detect-only) and the server response. Escalate when an attack was allowed and the server returned success.

**Follow-up trap:** *"Can an IDS see inside HTTPS traffic?"*
Not without TLS inspection/decryption. Otherwise it sees only metadata (SNI, certificate, sizes).

**One-line revision:** Firewall = rules. IDS = alerts out-of-band. IPS = blocks inline. WAF = protects web apps at L7.

---

### Q22. Explain SPF, DKIM and DMARC.

**Say this (60-90 seconds):**
"SPF is a DNS TXT record listing which servers may send mail for a domain, for example `v=spf1 ip4:192.0.2.10 include:_spf.example.com -all`. It checks the envelope sender, the Return-Path. DKIM adds a cryptographic signature to the headers and body, verified with a public key in DNS. That proves the message wasn't altered and was authorised by the signing domain. DMARC ties them together. It requires SPF and/or DKIM to pass and align with the visible From domain, and sets a policy: `p=none` to monitor, `p=quarantine` or `p=reject`, plus aggregate reports. So a spoofed email can pass SPF for the attacker's own domain yet fail DMARC, because that domain doesn't align with the From address."

**Explanation:**
- **Alignment** is the key idea: SPF and DKIM authenticate *a* domain, and DMARC checks it's the *same* domain the user sees.
- `-all` is a hard fail and `~all` a soft fail. The DKIM key lives at `<selector>._domainkey.<domain>`. `p=none` enforces nothing.

**Worked example:**
```
From: "Finance Team" <finance@example.com>
Return-Path: <bounce@mailer.example.test>
Authentication-Results: spf=pass smtp.mailfrom=mailer.example.test;
   dkim=pass header.d=mailer.example.test; dmarc=fail (p=reject) header.from=example.com
→ Passes for the wrong domain; no alignment → spoof of example.com
```

**SOC action:** Read `Authentication-Results` first. A DMARC fail on your own or a partner's domain means: run the phishing playbook and scope recipients.

**Follow-up trap:** *"If SPF, DKIM and DMARC all pass, is the email safe?"*
No. Look-alike domains the attacker owns (e.g., `examp1e.com`) and compromised legitimate mailboxes pass all three.

**One-line revision:** SPF = allowed senders (Return-Path). DKIM = signed, unaltered. DMARC = pass + align + policy.

---

### Q23. How do you analyse a reported phishing email?

**Say this (60-90 seconds):**
"First, collect safely: get the original `.eml` or `.msg` with full headers, and never click links or open attachments on my workstation. Second, check headers: compare From, Reply-To and Return-Path for mismatches, read Received lines bottom-up to find the originating IP, and check Authentication-Results for SPF, DKIM and DMARC. Third, analyse indicators: defang and extract URLs, check domain age and reputation, and detonate attachments only in an isolated sandbox, checking hashes first. Fourth, scope: search mail logs for the same sender, subject or URL to find every recipient, and check proxy logs to see who clicked. Fifth, respond: purge the message, block the sender, domain and URL, and reset credentials for anyone who submitted them."

**Explanation:**
- The bottom Received line is the earliest hop. Lines added before your own gateway can be forged, so trust from your boundary inward.
- **Defang** everything in tickets (`hxxps://`, `[.]`). Look up hashes before uploading, so you don't leak confidential files.

**Worked example:**
```
From: "IT Helpdesk" <helpdesk@example.com>
Reply-To: helpdesk-support@login-example.test
Received (bottom): from mail.login-example.test [198.51.100.44]
Authentication-Results: spf=pass smtp.mailfrom=login-example.test; dmarc=fail header.from=example.com
URL: hxxps://login-example[.]test/verify  (registered 2 days ago)
Scope: 37 recipients; 4 visited; s.reddy POSTed credentials 10:14
```

**SOC action:** Purge and block per the playbook. Escalate immediately if anyone submitted credentials or ran an attachment, and name them.

**Follow-up trap:** *"Only one user reported it. Is your job done?"*
No. Scope across all recipients. Usually several people received it, and the reporter is rarely the only one.

**One-line revision:** Collect safely → Headers → Indicators → Scope → Respond. One report means many recipients.

---

### Q24. What is Business Email Compromise (BEC), and how does it differ from regular phishing?

**Say this (60-90 seconds):**
"BEC is fraud where the attacker impersonates or takes over a trusted business email account, such as a CEO, a vendor or finance, to trick victims into wiring money or sharing sensitive data. Unlike mass phishing, BEC often has no malware and no links. It relies on social engineering, so link and attachment scanners miss it. A typical example is a 'vendor' email saying, 'Our bank details changed, please pay invoice INV-2291 of ₹18,40,000 to this new account.' The detection signals are newly created inbox rules, especially ones forwarding to external addresses or moving mail into RSS Feeds or Archive; logins from unusual locations; and look-alike domains. The key control is out-of-band verification, a phone call to a known number, before any payment change."

**Explanation:**
- **Impersonation** uses look-alike domains. **Account takeover** uses the real mailbox, so it passes SPF, DKIM and DMARC.
- Inbox rules hide the real owner's replies. Because the loss is financial, speed matters: finance needs to know fast.

**Worked example:**
```
9 Dec 10:52  "Bank details changed – use new account for INV-2291 (₹18,40,000)"
  From: accounts@vendor-example.test   (real vendor: vendor.example.test)
  No links/attachments; SPF/DKIM/DMARC pass (attacker owns look-alike)
Finance mailbox: 10:31 sign-in from 203.0.113.140 (new country, new device)
                 10:40 new inbox rule: from "vendor.example.test" → move to RSS Feeds
```

**SOC action:** Escalate high and get finance alerted via the escalation path to hold payment. Recommend removing the rule, revoking sessions and resetting credentials.

**Follow-up trap:** *"What mailbox artefact strongly suggests account takeover?"*
A newly created **inbox forwarding or deletion rule**, especially one hiding replies from the real owner.

**One-line revision:** BEC = social engineering, often no payload. Look for inbox rules, odd sign-ins and look-alikes. Verify payments out-of-band.

---

## L1 Interview Checklist

### Night before
- [ ] Say Q1, Q4, Q10, Q12 and Q23 aloud, each under 90 seconds, using D-E-A
- [ ] Re-attempt all 24 follow-up traps without looking
- [ ] Re-read the job description and note the SIEM/EDR stack, shift pattern (24×7 is common), and MSSP vs in-house
- [ ] Prepare a 60-second introduction and 2 STAR stories
- [ ] Check every tool on your resume. Be able to go deep on each one, or remove it
- [ ] Virtual interview: test camera, mic, network and screen-share
- [ ] Prepare 3 questions for the interviewer (L1 authority, tuning culture, L1→L2 path)
- [ ] Sleep. No new topics

### In the room
- [ ] Use D-E-A for concepts and a timeline for scenarios
- [ ] Name logs and fields ("4625, SubStatus, IpAddress"), never just "check the logs"
- [ ] Think aloud. The process is graded, not only the answer
- [ ] State your escalation boundary ("per the runbook, I escalate here")
- [ ] Always mention scope: who else, which other hosts
- [ ] Call thresholds starting points, tuned to a baseline
- [ ] If you don't know, say so, and explain how you'd find out

### Numbers to memorise

| Topic | Value |
|---|---|
| Logon success / failure / logoff | 4624 / 4625 / 4634, 4647 (user-initiated) |
| Explicit creds / special privileges / lockout | 4648 / 4672 / 4740 |
| Kerberos TGT / service ticket / pre-auth fail; NTLM | 4768 / 4769 / 4771; 4776 |
| Process creation | 4688; Sysmon 1 (3 = network, 22 = DNS) |
| User created; group add local / global / universal | 4720; 4732 / 4728 / 4756 |
| Task; service | 4698; 7045 (System) / 4697 (Security) |
| Log cleared Security / System; audit policy changed | 1102 / 104; 4719 |
| Logon types | 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 cleartext, 9 NewCredentials, 10 RDP, 11 cached |
| 4625 SubStatus | 0xC000006A bad password, 0xC0000064 no such user, 0xC0000234 locked, 0xC0000072 disabled |
| Kerberos encryption | 0x17 RC4 (roasting signal); 0x11/0x12 AES; AS-REP = PreAuthType 0 |
| MITRE | T1110.001 brute force, T1110.003 spraying, T1558.003 Kerberoasting, T1558.004 AS-REP |
| Ports | 22, 25, 53, 80/443, 88, 135, 139/445, 389/636, 1433, 3306, 3389, 5985/5986 |
| DMARC policy | p=none / p=quarantine / p=reject |
| CERT-In log retention | 180 days, within Indian jurisdiction (April 2022 directions) |
| RECOMMENDED thresholds | Brute force ≥10/account/5 min; spraying ≥15 accounts/source/10 min; Kerberoast ≥10 SPNs/5 min; success-after-fail ≥10/10 min; DNS label >50 chars; DGA >50 NXDOMAIN/10 min; beacon ≥50/24 h, <10% deviation; triage ±30 min |

### Red flags to avoid
- [ ] **Bluffing:** "I'd check the logs" without naming logs or fields
- [ ] **Closing on a clean hash:** no reputation isn't proof of safety
- [ ] **Over-stepping:** wiping servers or notifying regulators yourself as L1
- [ ] **Forgetting scope:** fixing one mailbox or host and stopping there
- [ ] **Destroying evidence:** powering off hosts, uploading confidential files to public sandboxes
- [ ] **Tool-only answers:** product names instead of concepts
- [ ] **Universal thresholds:** presenting numbers as fixed rules
- [ ] **Resume inflation:** listing tools you can't discuss
- [ ] **Rambling:** no structure. Use D-E-A or a timeline
- [ ] **Dismissing shifts, documentation or runbooks**

---

## 7-Day Revision Plan

| Day | Focus | Tasks | Done when |
|---|---|---|---|
| 1 | Q1–Q4 | Tiers, alert funnel, TP/FP/TN/FN + benign TP, 5-step triage; D-E-A aloud | Triage steps recited in order in under 90 s |
| 2 | Q5–Q8 | Prioritisation formula, CIA examples, Pyramid of Pain, MTTD/MTTA/MTTR; rank a 5-alert mock queue | You can draw the Pyramid and justify a queue order |
| 3 | Q9–Q12 | Memorise authentication IDs, logon types, SubStatus codes; generate 4625/4624 in a lab VM and find them in a SIEM | You can read a raw 4624: type, package, Logon ID |
| 4 | Q13–Q16 | Enable command-line auditing and Sysmon; memorise persistence/anti-forensics IDs; write success-after-fail and spraying logic | Kerberoasting and AS-REP signals stated in one breath each |
| 5 | Q17–Q21 | Find a SYN scan and DNS traffic in a sample PCAP; memorise ports; spot a beacon (interval + size + prevalence) | You can say "alerted vs blocked" for any device log |
| 6 | Q22–Q24 | Analyse 2 `.eml` headers end-to-end; write one phishing escalation note | DMARC alignment explained from a real header |
| 7 | Mock + review | 45-minute mock interview; all 24 traps; "Numbers to memorise" table; rest | 20 or more of the 24 traps right without notes |

---

## Sources

- Microsoft Learn: Windows security auditing event reference (4624, 4625, 4688, 4720, 4728, 4732, 4768, 4769, 1102 and related events). learn.microsoft.com
- Microsoft Learn: Sysmon (Sysinternals) documentation. learn.microsoft.com
- MITRE ATT&CK: T1110 Brute Force (.001, .003); T1558 Steal or Forge Kerberos Tickets (.003, .004). https://attack.mitre.org
- CERT-In: Directions under Section 70B(6) of the IT Act, 2000 (28 April 2022), covering 180-day ICT log retention. https://www.cert-in.org.in
- NIST: Computer Security Incident Handling Guide (SP 800-61) and the NIST glossary for event and incident terms. https://www.nist.gov
- IETF RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC).

*All examples, IP addresses, domains, accounts and hashes are synthetic. Thresholds marked RECOMMENDED are starting points only and must be baselined and tuned for each environment.*
