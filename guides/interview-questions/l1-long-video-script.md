# The Blue Team Files: Long-Form Video Script
## 24 SOC L1 Interview Questions: Answers, Event IDs and the Follow-Up Traps

**Runtime and pace:** 2,532 narration words at an assumed **145 wpm**, which is 17:28 of speech. With pause beats, stings and quiz holds, the video comes to about **17:50 (estimated)**. The timestamps below are cumulative estimates; re-time them from the final edit.
**Source:** l1-guide.md and l1-deck-content.md, Q1-Q24 only.
**Script convention:** Lines that start with **NARRATOR:** are spoken and are the only lines counted as narration. Production cues are in `[brackets]` on their own lines: `[Visual: ...]`, `[On-screen text: ...]`, `[B-roll: ...]`, `[SFX: ...]`, `[PAUSE BEAT]`. Scene headings (`###`) are not spoken.
**Data policy:** Every host, IP, user, domain, ticket, time and log line is synthetic. IPs come from the documentation ranges (192.0.2.x, 198.51.100.x, 203.0.113.x), internal hosts use private 10.x addresses, and domains are example.com or *.test. Event IDs, logon types, SubStatus codes, encryption types and MITRE IDs come from the guide's verified facts.
**Thresholds:** Every number shown on screen as RECOMMENDED is a starting point to baseline and tune for each environment. None of them is a fixed rule or a vendor-official value.

---

## Packaging

**Title options (each makes a finite-list promise the viewer can hold us to):**
1. 24 SOC L1 Interview Questions (and the Follow-Up Traps That Fail Candidates)
2. SOC Analyst L1 Interview: 24 Questions, 3 Blocks, One Checklist
3. Answer All 24 SOC L1 Interview Questions in 90 Seconds Each

**Thumbnail text (pick one):** `24 QUESTIONS. 3 TRAPS.` · `L1 SOC: 24 ANSWERS` · `THE FOLLOW-UP TRAP`

**Description draft:**
> The 24 questions L1 SOC interviews keep coming back to, in 3 blocks: fundamentals and triage, SIEM and Windows Event IDs, network and email. Each answer comes with a worked example, the exact line to say, and the follow-up trap behind it.
> All logs, IPs, users and domains are synthetic. Thresholds are RECOMMENDED starting points that you tune to a baseline.
>
> Chapters:
> [CHAPTERS PLACEHOLDER: paste the YouTube chapter list from the section below once it's re-timed]

**Pinned comment:**
> Which follow-up trap would have caught you: "the hash is clean, close it?", "spraying vs brute force", or "SPF passed, so it's safe?" Tell me the question number 👇

---

## YouTube Chapter List (ready to paste)

```
00:00 Hook: 24 questions, 3 blocks
00:45 Agenda
01:25 Block 1: Fundamentals & Triage (Q1-Q8)
06:37 Block 2: SIEM & Event IDs (Q9-Q16)
12:00 Block 3: Network & Email (Q17-Q24)
16:26 The L1 Interview Checklist
16:56 Quiz & Recap
17:25 Close: Which trap got you?
```

---

## HOOK (00:00-00:45)

[Visual: Black screen. A single SIEM alert row slides in: `Multiple failed logons · j.rao · Medium`]
[On-screen text, frame 1: 24 SOC L1 INTERVIEW QUESTIONS · 3 BLOCKS]

**NARRATOR:** Twenty-four questions in three blocks. That's the whole L1 SOC interview, and by the end you'll answer every one out loud in ninety seconds.

[SFX: low hit. The alert row turns amber.]

**NARRATOR:** Candidates rarely lose marks on the definition. They lose them on the follow-up. "The hash is clean, so do you close it?" "SPF passed, so it's safe?" One confident wrong word is all it takes.

[On-screen text: DEFINITION ✓ · FOLLOW-UP ✗]

**NARRATOR:** So every answer comes with real Event IDs, synthetic log lines you can lab, the exact line to say, and the trap behind it.

[PAUSE BEAT]

**NARRATOR:** One of those traps catches almost everyone, because the obvious detection misses the attack completely. It's in Block Two. Stay for it.

[Visual: Title sting: THE BLUE TEAM FILES]

---

## AGENDA (00:45-01:25)

[Visual: Deck S02. The three blocks build one at a time, with a checklist icon at the bottom.]

**NARRATOR:** Here's the map. Block One covers fundamentals and triage: roles, the alert funnel, true and false positives, triage, priorities and metrics. Block Two is SIEM and Windows Event IDs: 4624, 4625, logon types, spraying, Kerberoasting, plus a detection you'll write yourself. Block Three is network and email: scans, ports, DNS tunnels, beacons, IDS versus WAF, DMARC, phishing and Business Email Compromise.

[On-screen text: DEFINE → EXAMPLE → SOC ACTION]

**NARRATOR:** One method runs through all three: Define, Example, SOC Action. That's one sentence, one concrete detail, and what you do next. At the end there's a checklist that ticks off every block. Let's go.

---

## BLOCK 1: FUNDAMENTALS & TRIAGE (Q1-Q8) · 01:25-06:37

### Scene 1: "Who Owns the Queue" (Q1-Q2)

[Visual: Deck S03. A funnel animation: millions of events → hundreds of alerts → a handful of incidents.]

**NARRATOR:** Question one: what does a SOC do, and how do the tiers differ? A SOC monitors, detects, investigates and responds around the clock. L1 owns the queue. You triage, validate, enrich, close false positives with a written reason, and escalate within the SLA. L2 correlates, scopes and contains. L3 hunts and builds detections.

[On-screen text, log line: `4625 x 120 j.rao src=10.20.4.31 09:12-09:19 → 4624 Type 3 09:19:44`]

**NARRATOR:** Picture this. A hundred and twenty 4625 failures for j.rao, then a 4624 success at 09:19:44. You confirm the sequence, map the IP to j.rao's laptop, and escalate with the evidence attached.

**NARRATOR:** That's question two in miniature. Each 4625 is an event. The rule that fired is an alert. Success after failure, followed by odd activity, makes it an incident.

[On-screen text: SAY THIS]

**NARRATOR:** Say this: "L1 triages and escalates, L2 investigates and contains, L3 hunts and engineers. My key skill is knowing where my authority ends."

[On-screen text: ⚠ TRAP]

**NARRATOR:** The trap: "Should L1 isolate the host?" A confident yes is wrong. It depends on the runbook and the authority matrix. And is every incident a breach? No. A breach means data was confirmed accessed or disclosed.

### Scene 2: "Four Verdicts" (Q3 + Q8)

[Visual: Deck S04. A 2x2 grid of TP, FP, TN and FN lights up one cell at a time.]

**NARRATOR:** Question three. A false negative is the most dangerous, because the attack runs and you never see it. A false positive is the most costly, because it burns analyst time.

**NARRATOR:** Here's the answer that sets you apart: the benign true positive. Say PsExec runs from a jump host under change ticket CHG-4471. The rule worked and the activity was authorised. If you close it as a false positive, a working rule looks broken and someone tunes it away.

**NARRATOR:** That links to question eight, metrics: MTTD, MTTA, MTTR, false-positive rate per rule, and escalation accuracy. Take an "Any PowerShell" rule that fires four hundred times a week and catches four true positives. That's a ninety-nine percent false-positive rate. That's how alert fatigue starts, and it's how real attacks slip past.

**NARRATOR:** Say this: "False negatives are the most dangerous, false positives the most costly, and fatigue links the two."

**NARRATOR:** The trap: "Is a low MTTR always good?" Not if it comes from closing tickets early. And if they ask how you'd even find false negatives, the answer is hunting, attack simulation and post-incident reviews.

### Scene 3: "Five Steps" (Q4-Q5)

[Visual: Deck S05 flow. Each step lights up as it's named.]
[On-screen text: READ → VALIDATE → ENRICH → SCOPE → DECIDE]

**NARRATOR:** Question four is the one you can't fumble: walk me through triage. It's five steps: read, validate, enrich, scope, decide.

[On-screen text: `Rare outbound · FIN-LT-112 → 203.0.113.77:443 · 11:40`]

**NARRATOR:** Here's a live one. The firewall log confirms an allow at 11:40:03 with 4.1 kilobytes out, so it isn't a parsing bug. The destination was first seen today, from one host out of about five thousand, and that host is a Finance laptop. Now scope it, using a recommended starting window of plus or minus thirty minutes. At 11:38, Sysmon shows Word spawning hidden, encoded PowerShell. Your decision is to escalate as likely macro execution plus command-and-control.

**NARRATOR:** Say this: "I read, validate, enrich, scope and decide, and I document what I checked, not just what I concluded."

**NARRATOR:** The trap: "The hash is clean on reputation sites. Do you close it?" No. A clean reputation doesn't prove anything is safe, because new malware has no history. Judge the behaviour.

**NARRATOR:** Question five: there are fifty alerts in the queue. Prioritise by severity times asset criticality times confidence. A medium on a domain controller beats a high on a lab VM. Anything showing progression, like a success after failures, execution or a privilege change, jumps the queue. Group alerts by entity so you see one story instead of ten tickets. If two criticals land at once, tell the shift lead.

### Scene 4: "What's Actually at Risk" (Q6-Q7)

[Visual: Deck S06. The C, I and A pillars each light up with a log line.]

**NARRATOR:** Question six is the CIA triad, answered with SOC examples. For confidentiality, 2.1 gigabytes leave 10.30.2.40 for storage.example.test overnight. For integrity, Event 1102 shows the Security log on FS02 cleared at 03:12 with no change ticket. For availability, 1,800 files are renamed to .locked in four minutes.

**NARRATOR:** The trap: "Which pillar does ransomware hit?" Availability first, but double extortion steals data before it encrypts, so it hits confidentiality too.

[Visual: Pyramid of Pain builds bottom to top. Slow down at TTPs.]

**NARRATOR:** Question seven: an IOC is evidence that something happened, like a hash, an IP or a domain. An IOA is behaviour in progress, like Word spawning PowerShell. The attacker can swap the hash and the IP, but the behaviour survives. On the Pyramid of Pain, TTPs sit at the top because they hurt most to change.

**NARRATOR:** Say this: "IOCs are cheap and fast, but they expire. IOAs catch the behaviour." If they push back with "So IOCs are useless?", the answer is no. They're cheap, fast and great for retro-hunting. They're just short-lived.

[PAUSE BEAT]
[On-screen text: QUICK CHECK: Medium alert on a DC vs High on a lab VM?]

**NARRATOR:** Quick check: which one do you take first? The domain controller. That's Block One done.

---

## BLOCK 2: SIEM & EVENT IDS (Q9-Q16) · 06:37-12:00

### Scene 5: "Follow One Event" (Q9)

[Visual: Deck S07 pipeline. A single glowing log line travels through each stage.]

**NARRATOR:** Question nine: how does a SIEM work end to end? It collects, normalises, enriches, correlates, alerts and retains. Follow one VPN login for k.das from 203.0.113.50. It's normalised into common fields, then enriched: the country is unexpected and the user is in Finance. Eight minutes later, EDR sees rundll32 running from the Temp folder on k.das's laptop. Correlation joins the two, and the result is a High alert.

**NARRATOR:** Say this: "Detection quality depends on data quality." For roles in India, know that CERT-In requires a hundred and eighty days of log retention within the country.

**NARRATOR:** The trap: "An expected alert never fired." Check log-source health first, because a broken parser silently stops rules from matching.

### Scene 6: "The Numbers" (Q10-Q11)

[Visual: Deck S08. Event IDs stamp onto the screen in rhythm.]
[On-screen text: 4624 ✓ · 4625 ✗ · 4672 ADMIN · 4740 LOCKOUT · 4768 TGT · 4769 TICKET]

**NARRATOR:** Question ten. Say it with me: 4624 is success, 4625 is failure, 4672 is an admin logon, 4740 is a lockout, 4768 is a TGT and 4769 is a service ticket.

[On-screen text, log line: `DC01 · 4625 x 30 adm.s.kulkarni → 4624 + 4672 · LogonId 0x3E7A91`]

**NARRATOR:** On DC01 there are thirty failures for adm.s.kulkarni, then a 4624 and a 4672 sharing one Logon ID. That ID ties the session together: a privileged success after failures. Escalate.

**NARRATOR:** The trap: "Where are 4768 and 4769 logged?" On the domain controller.

**NARRATOR:** Question eleven is logon types. Type 3 is network, type 9 is runas with netonly, and type 10 is RDP. On their own they're normal, so context decides. A Type 9 with logon process seclogo can point to pass-the-hash. Say r.nair in HR has made zero RDP sessions in thirty days. Suddenly there's a Type 10 to APP-SRV-03, then network logons to three workstations in six minutes. That's the shape of lateral movement.

**NARRATOR:** Say this: "I read the logon type together with the source IP and the auth package, against a baseline." The trap: "Type 3 on a file server?" That's normal. Chase the outliers.

### Scene 7: "The Trap From the Hook" (Q12 + Q16)

[RETENTION BEAT]
[Visual: Return to the hook's amber alert row, then hard cut to Deck S10.]

**NARRATOR:** Remember the trap I promised at the start, the one that catches almost everyone? This is it.

**NARRATOR:** Question twelve: brute force versus password spraying. Brute force is many passwords against one account. You see forty-seven 4625s on a.joshi in four minutes with SubStatus 0xC000006A, which means bad password, and it often ends in a 4740 lockout.

**NARRATOR:** Spraying flips that. From 203.0.113.45, forty-one different users fail in nine minutes, one or two tries each. Then at 10:11:30 comes a 4624 for m.shetty.

[On-screen text: SPRAYING NEVER TRIPS THE LOCKOUT]

**NARRATOR:** Here's the trap. Spraying never trips the lockout, so a lockout-only rule sees nothing. The fix is in what you group by. For brute force, the recommended starting point is ten failures for one account in five minutes. For spraying, it's fifteen distinct accounts from one source in ten minutes. Tune both to your baseline.

**NARRATOR:** Say this: "For brute force I group by account. For spraying I group by source and count distinct users." If the source turns out to be your own VPN concentrator, pivot to the VPN logs.

[Visual: Deck S12, pseudo-code typing out.]

**NARRATOR:** That sets up question sixteen: write a detection for success after failures. Group 4625 and 4624 by user and source over ten minutes. Flag ten or more failures, which is the recommended starting point, followed by a success. The trap: "Failures come from IP A and the success from IP B?" Add a variant that drops the source IP.

[PAUSE BEAT]
[On-screen text: PAUSE. SAY THE SPRAYING ANSWER OUT LOUD.]

### Scene 8: "After the Door Opens" (Q13-Q14)

[Visual: Deck S11. A night-time DC01 timeline.]

**NARRATOR:** Question thirteen: 4688 and Sysmon 1 both log process creation. But 4688 only records the command line if Group Policy enables it, and without that you only know PowerShell started. Sysmon adds hashes. Sysmon 3 covers network connections and Sysmon 22 covers DNS.

[On-screen text: `02:13 4720 svc_bkp2 → 4728 Domain Admins by t.verma → 02:36 1102 FS02`]

**NARRATOR:** Question fourteen: what does an attacker leave behind? At 02:13 on DC01 you see a 4720, the new user svc_bkp2. Then a 4728 adds it to Domain Admins, which is a global group, so the event is 4728, not 4732. At 02:36 there's a 1102: the log was cleared.

**NARRATOR:** Say this: "New accounts, group adds, tasks, services and cleared logs point to persistence, privilege and anti-forensics." The trap: "The log's gone. Now what?" Use the SIEM copies, EDR telemetry, and the 1102 itself, because it records who cleared it.

### Scene 9: "The Ticket Nobody Notices" (Q15)

[Visual: Deck S12. Kerberos ticket icons multiply on screen.]

**NARRATOR:** Question fifteen: Kerberoasting. The attacker requests service tickets for SPN accounts and cracks them offline. Look for 4769 with encryption type 0x17, which is RC4. Here, d.kapoor requests twenty-three services in two minutes against a baseline of about three a day. The recommended flag is ten distinct SPNs in five minutes. Its cousin, AS-REP roasting, shows up as a 4768 with pre-auth type zero.

**NARRATOR:** Say this: "Kerberoasting is T1558.003. I hunt 4769 with RC4 across many SPNs from one user, and I baseline the legacy apps that genuinely still use RC4."

**NARRATOR:** The trap: "Why can't the DC block the cracking?" Because the cracking happens offline. The ticket request is your only signal.

---

## BLOCK 3: NETWORK & EMAIL (Q17-Q24) · 12:00-16:26

### Scene 10: "Knocking on Doors" (Q17-Q18)

[Visual: Deck S13. A subnet grid lights up cell by cell on 445.]

**NARRATOR:** Block Three. Question seventeen: the TCP handshake is SYN, SYN-ACK, ACK. A SYN scan sends the SYN and then resets instead of finishing the handshake. Say 10.20.7.55 hits every address from .1 to .254 on port 445 in ninety seconds, and it isn't a registered scanner. Internal source, internal risk. Treat it as a compromise until it's proven otherwise.

**NARRATOR:** Question eighteen: ports. Know 22, 53, 88, 445, 1433, 3389 and 5985 at a glance. RDP exposed to the internet gets escalated as an exposure. So do databases like 1433 or 3306 if they're allowed from the internet. SMB from one workstation to another points to lateral movement.

**NARRATOR:** Say this: "A port is a convention, not a guarantee." That's because the trap is "Port 443 means HTTPS?" Not if there's no TLS handshake and the packets are a fixed 512 bytes.

### Scene 11: "Whispers in the Traffic" (Q19-Q20)

[Visual: Deck S14. A DNS query waterfall, then a heartbeat-style interval chart.]

**NARRATOR:** Questions nineteen and twenty cover covert channels. DNS tunnelling shows up as long, random subdomains, usually TXT-heavy: 3,112 TXT queries in an hour, 3,108 of them unique. The recommended flag is labels longer than fifty characters. A DGA looks different: one host producing a flood of NXDOMAIN responses for random names. The recommended flag there is more than fifty NXDOMAINs in ten minutes, and Sysmon 22 then tells you which process made the lookups.

**NARRATOR:** Beaconing is malware checking in on a rhythm. 10.30.2.112 reaches 203.0.113.77 1,079 times, every 60.1 seconds plus or minus 3.2, and only one host out of five thousand talks to it. The recommended flag is fifty connections in twenty-four hours with under ten percent deviation.

**NARRATOR:** Say this: "Regular interval, consistent size, long duration, low prevalence." The trap: "Windows Update beacons too." Use prevalence and allowlists, and verify the process in EDR. And if clients use DNS-over-HTTPS? Detection gets much harder, so the organisation should force internal resolvers.

### Scene 12: "Alerted Is Not Blocked" (Q21)

[Visual: Deck S15. Four device icons, with the WAF in amber.]

**NARRATOR:** Question twenty-one. A firewall allows or blocks traffic. An IDS alerts out-of-band, so the traffic has already got through. An IPS sits inline and blocks. A WAF guards web apps at Layer 7. Signature detection matches known patterns, while anomaly detection flags anything that deviates from a baseline. Say a WAF in detect-only mode flags a path-traversal request for /etc/passwd, and the server answers 200 with 1,842 bytes.

**NARRATOR:** Say this: "Alerted is not blocked, so I check the action field and the server response." The trap: "Can an IDS see inside HTTPS?" Not without TLS inspection.

### Scene 13: "Read the Headers" (Q22-Q23)

[Visual: Deck S16. An email header with fields highlighted line by line.]
[On-screen text: `From: helpdesk@example.com · Reply-To: login-example.test · spf=pass · dmarc=fail`]

**NARRATOR:** Question twenty-two. SPF lists the servers allowed to send for a domain. DKIM proves the message is signed and unaltered. DMARC requires one of them to pass and align with the visible From domain.

**NARRATOR:** Question twenty-three: analyse this phish. SPF passes, but for login-example.test. DMARC fails for example.com, so there's no alignment. Collect the original .eml, read the headers, then defang and sandbox the URL. Never click it. Scope it next: thirty-seven recipients, four visits, and s.reddy submitted credentials at 10:14. Purge the message, block the sender, reset the account and escalate now.

**NARRATOR:** Say this: "Collect, headers, indicators, scope, respond." The trap: "Only one person reported it. Are you done?" No. Scope every recipient. And if SPF, DKIM and DMARC all pass, is it safe? Hold that thought for the last question.

### Scene 14: "No Malware, No Link" (Q24)

[Visual: Deck S17 timeline. Slow push-in.]

**NARRATOR:** The last one is Business Email Compromise, and it needs no malware and no link. At 10:31 a finance mailbox signs in from 203.0.113.140, from a new country on a new device. At 10:40...

[PAUSE BEAT]

**NARRATOR:** ...an inbox rule starts hiding the real vendor's replies. At 10:52, a look-alike vendor writes: "Bank details changed. Please pay INV-2291 to this new account." SPF, DKIM and DMARC all pass.

**NARRATOR:** As L1, you escalate high and get the payment held, and you recommend removing the rule, revoking sessions and verifying by phone. Here's the callback to the hook: all three passing doesn't make it safe. The trap: "Which artefact suggests takeover?" A new inbox rule.

---

## CHECKLIST (recap) · 16:26-16:56

[Visual: Deck S19. Each line ticks with an SFX as it's spoken.]

**NARRATOR:** Here's your checklist. For fundamentals: the tiers, event, alert and incident, and the benign true positive. For triage: read, validate, enrich, scope, decide. For Event IDs: 4624, 4625, 4672, 4728, 1102, and 4769 at 0x17. For network: scans, exposed ports, tunnels, beacons, and alerted isn't blocked. For email: DMARC alignment, phishing scope and BEC inbox rules. And the method for every answer is Define, Example, SOC Action. Thresholds are always starting points.

---

## QUIZ & RECAP (rapid fire) · 16:56-17:25

[Visual: Deck S18. Five cards, each with a five-second countdown.]

**NARRATOR:** Five questions. Answer before I do. Forty-one users, one or two failures each, from one IP.

[PAUSE BEAT: 5 s]

**NARRATOR:** That's spraying. Which event shows a user being added to Domain Admins? 4728. What does 4769 at 0x17 across many SPNs mean? Kerberoasting. The IDS alerted, so was the attack blocked? No. SPF passes but DMARC fails. What's missing? Alignment.

---

## CLOSE · 17:25-17:50

[Visual: Back to the hook frame. The alert row turns teal: RESOLVED.]

**NARRATOR:** That's all twenty-four. Now tell me in the comments which follow-up trap would have caught you, and give me the question number.

**NARRATOR:** Next time we move up to L2, with full scenarios where you own the investigation from the first alert to containment. This is The Blue Team Files.

[End screen: L2 scenarios video slot (no date promised) + subscribe]

---

## Production Notes

### Slide map (deck: l1-deck-content.md)

| Chapter | Deck slides |
|---|---|
| Hook | S01 (title), j.rao alert row from S03 |
| Agenda | S02 |
| Block 1 · Fundamentals & Triage | S03 (Q1-Q2), S04 (Q3, Q8), S05 (Q4-Q5), S06 (Q6-Q7) |
| Block 2 · SIEM & Event IDs | S07 (Q9), S08 (Q10), S09 (Q11), S10 (Q12), S12 (Q16 + Q15), S11 (Q13-Q14) |
| Block 3 · Network & Email | S13 (Q17-Q18), S14 (Q19-Q20), S15 (Q21), S16 (Q22-Q23), S17 (Q24) |
| Checklist | S19 |
| Quiz | S18 |
| Close | S01 reprise; S20 (sources) as an end-card overlay |

Note: the video runs S12 before S11 so that Q16's code follows straight on from the spraying payoff, then comes back to S12 for Q15.

### B-roll list
1. A dark SOC room with monitor glow (stock or self-shot, with no real dashboards or customer data visible).
2. A SIEM-style alert queue scrolling past. Mock it up with only the synthetic rows from this script.
3. A funnel animation: events → alerts → incidents.
4. A 2x2 TP/FP/TN/FN grid.
5. Typing on a keyboard, close-up, for the "write the detection" beat.
6. Kerberos ticket icons multiplying (motion graphic).
7. A subnet grid lighting up on port 445 (motion graphic).
8. A heartbeat-style beacon interval chart (60.1 s ± 3.2 s).
9. An email header with field-by-field highlights (mock .eml, example.com / *.test only).
10. An invoice and bank-change email mock-up (INV-2291, vendor-example.test).
11. The Pyramid of Pain building bottom to top.

### QC notes
- **Pace:** Target 145 wpm. Slow to about 120 wpm for the Event ID list, logon types and timestamps. Allow 1-2 s of silence at every `[PAUSE BEAT]` and 5 s on each quiz card.
- **Numbers:** Read Event IDs as "forty-six twenty-four", hex as "zero-x-one-seven", and IPs only when they're also on screen. Check every on-screen log line against the script; they must match exactly.
- **Captions:** Upload a corrected SRT. Don't rely on auto-captions for Event IDs, SubStatus codes, hex values or hostnames. Keep lines to 42 characters or fewer and Event IDs in digits.
- **Synthetic-data check:** Every IP is in 192.0.2.x / 198.51.100.x / 203.0.113.x or private 10.x, and every domain is example.com or *.test. Before export, show no real tool UIs with live data.
- **Thresholds:** Every on-screen threshold carries the RECOMMENDED tag.
- **Audio:** Normalise to about -14 LUFS integrated. Duck music under narration by 18-20 dB and pull it out completely in Scene 7 (the trap payoff) and on the BEC pause.
- **Chapters:** The first chapter must start at 00:00, there must be at least 3 chapters, and each must be 10 s or longer. Re-time them from the final edit before publishing.
