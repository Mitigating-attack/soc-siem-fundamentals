# L2 SOC Interview — Long-Form Video Script
The Blue Team Files | SOC Analyst Interview Series · Level 2 (L2) · Companion to the L2 guide and the 20-slide L2 deck

## Header

**Title options (finite-list style):**
1. 24 L2 SOC Interview Questions (3 Battlegrounds Explained)
2. L2 SOC Analyst Interview: 24 Questions, Each With a Twist
3. The 24 Questions That Decide Your L2 SOC Interview

**Target runtime:** about 17 minutes of narration (16:54 at 140 wpm), inside the 15-20 minute window; visual pauses add a few seconds.
**Narration word target:** 2,200-2,700 spoken words at about 140 words per minute. Actual count and timings are in the timing table below.

**Thumbnail text options (4 words or fewer):**
1. 24 L2 TRAPS
2. MFA PASSED. STILL HACKED.
3. SOC L2: 24 QUESTIONS

**Description draft:**
Moving from L1 to L2 in a SOC? These are the 24 questions L2 interviewers actually ask, across 3 battlegrounds: endpoint and ATT&CK, identity and cloud, and incident response. Every question has a twist, and every answer follows one structure: Define, Evidence, Example, Action. All hosts, users, IPs and logs in this video are synthetic and made for training.

Chapters:
00:00 24 questions, 3 battlegrounds: the agenda
00:45 How L2 interviews are different
01:32 Battleground 1: endpoint (Q1-Q5)
05:10 Battleground 1: malware, ATT&CK, ransomware (Q6-Q8)
06:54 Mid-video recap
07:21 Battleground 2: identity (Q9-Q12)
10:00 Battleground 2: cloud and detection engineering (Q13-Q16)
12:21 Battleground 3: incident response, 2 AM (Q17-Q20)
14:26 Battleground 3: scenarios and reporting (Q21-Q24)
16:15 Final checklist

**Pinned comment draft:**
Which of the 24 twists would catch you out today? Reply with the question number (Q1-Q24) and I will answer the most common ones in the next video. The full written guide, with a model answer, worked example and checklist for every question, is linked in the description. Everything shown here is synthetic training data; never paste real hostnames, users or IPs from your employer in the comments.

**Production notes:**
- Narration lines start with `>`. Everything in [brackets] is direction, not spoken.
- Visual style: navy #0F2A44 background, teal #0E9A8B highlights, amber for traps and warnings.
- On-screen text stays short: one label or one ID at a time, never a paragraph.
- ATT&CK IDs and GUIDs appear on screen; the narrator does not read long IDs aloud.
- All data is synthetic: documentation IPs (198.51.100.x, 203.0.113.x, 10.x lab), domains ending .example, defanged URLs.

## Timing Table

Timings are computed from the narration word count of each chapter at 140 words per minute, rounded to the nearest second.

| # | Chapter | Start | Duration | Narration words | Questions covered |
|---|---|---|---|---|---|
| 1 | Opening: 24 questions, 3 battlegrounds, agenda | 00:00 | 0:45 | 105 | Hook (Q21 tease) + agenda |
| 2 | How L2 interviews are different | 00:45 | 0:47 | 109 | Answer structure |
| 3 | Battleground 1: endpoint | 01:32 | 3:38 | 509 | Q1, Q2, Q3, Q4, Q5 |
| 4 | Battleground 1: malware, ATT&CK, ransomware | 05:10 | 1:45 | 244 | Q6, Q7, Q8 |
| 5 | Mid-video recap | 06:54 | 0:26 | 61 | Recap of Q1-Q8 |
| 6 | Battleground 2: identity | 07:21 | 2:39 | 372 | Q9, Q10, Q11, Q12 |
| 7 | Battleground 2: cloud and detection engineering | 10:00 | 2:21 | 329 | Q13, Q14, Q15, Q16 |
| 8 | Battleground 3: incident response, 2 AM | 12:21 | 2:05 | 291 | Q17, Q18, Q19, Q20 |
| 9 | Battleground 3: scenarios and reporting | 14:26 | 1:50 | 256 | Q21, Q22, Q23, Q24 |
| 10 | Final checklist and close | 16:15 | 0:39 | 91 | Recap of all 24 |
| | **Total** | | **16:54** | **2,367** | **24 of 24** |

Start times are cumulative exact seconds rounded to the nearest second, so rounded durations may differ by one second from the start-time gaps.

**Coverage list:** Q1 AV vs EDR and silent agent · Q2 parent-child chains and web shell · Q3 encoded PowerShell · Q4 persistence and re-image · Q5 LSASS access · Q6 static vs dynamic analysis · Q7 ATT&CK coverage · Q8 ransomware precursors · Q9 PtH and PtT · Q10 impossible travel · Q11 MFA fatigue · Q12 DCSync · Q13 shared responsibility and CloudTrail · Q14 exposed key · Q15 Sigma and detection engineering · Q16 tuning · Q17 IR lifecycle · Q18 containment and volatility · Q19 phishing credentials · Q20 2 AM ransomware · Q21 svc_backup2 · Q22 4.2 GB upload · Q23 chain of custody and clocks · Q24 escalation note.

---

## CH01 — Opening: 24 Questions, 3 Battlegrounds (00:00)

[VISUAL: Black screen. A single terminal line types out in teal: "01:47 · 4720 · svc_backup2 created".]
[SOUND: One low synth hit as the line finishes.]

> One forty-seven in the morning. A new account, S V C backup 2, joins Domain Admins. No ticket.

[ON-SCREEN TEXT: 4728 · added to Domain Admins]
[PAUSE]

> An L1 analyst escalates it. An L2 analyst has to own it. Most candidates fail the L2 interview on the twist, not the topic.

[VISUAL: Title card. "24 QUESTIONS · 3 BATTLEGROUNDS" in teal on navy.]

> This video gives you the 24 questions L2 SOC interviewers actually ask, across 3 battlegrounds. Here is the full agenda before we start.

[VISUAL: Three panels slide in one by one, each with a number badge.]
[ON-SCREEN TEXT: 1 · Endpoint, malware, ATT&CK — Q1-Q8]

> Battleground one: endpoint, malware and MITRE ATT&CK. Eight questions.

[ON-SCREEN TEXT: 2 · Identity, cloud, detection engineering — Q9-Q16]

> Battleground two: identity, cloud and detection engineering. Eight more.

[ON-SCREEN TEXT: 3 · Incident response and scenarios — Q17-Q24]

> Battleground three: incident response and real scenarios, including a 2 AM ransomware call. Final eight. Then a checklist you can rehearse tonight.

[MUSIC: Low pulse starts under the agenda and fades under the next chapter.]

---

## CH02 — How L2 Interviews Are Different (00:45)

[VISUAL: Split screen. Left label "L1", right label "L2". Icons appear as each duty is named.]

> First, what changes at L2. An L1 analyst triages. Is this alert real, and who gets it next? An L2 analyst owns the investigation. You build the timeline. You find the scope. You recommend containment. And you tune the detection afterwards.

[ON-SCREEN TEXT: Investigate · Scope · Contain · Tune]

> So every L2 question comes with a twist. The agent went silent. The business refuses isolation. The user approved the push. The twist is the real question.

[VISUAL: Four blocks stack up, left to right.]
[ON-SCREEN TEXT: Define → Evidence → Example → Action]

> Answer every one in four moves. Define it in one sentence. Name the evidence, down to the field. Give one short example with a time and a host. Then say the action. Define, evidence, example, action.

[PAUSE]

> Let's start on the endpoint.

---

## CH03 — Battleground 1: Endpoint (01:32)

[VISUAL: Badge "BATTLEGROUND 1 · ENDPOINT". Then a server icon labelled FIN-SRV-03, 10.40.2.13.]
[ON-SCREEN TEXT: Q1 · AV vs EDR]

> Question one. Antivirus versus EDR, and the agent goes silent ten minutes after a high alert. Antivirus mainly blocks known bad files. EDR records what the host does: process chains, command lines, network connections, file and registry changes. And it lets you isolate the host.

[VISUAL: EDR heartbeat line pulses, then goes flat at 22:51.]
[ON-SCREEN TEXT: T1562.001 · Impair Defenses]

> Now the twist. Silence after a high alert is evidence. Attackers with admin rights stop the agent. So check the last heartbeat. Look for the sensor service stopping in the System log, event 7036. And ask the firewall whether the host is still talking.

[VISUAL: Firewall log rows scroll in, each showing 10.40.2.13 to 203.0.113.77 on port 443.]

> At 22:51 the agent goes quiet. At 22:53 the firewall shows the same server calling out every sixty seconds. Alive, and blind. Contain it at the network layer.

[ON-SCREEN TEXT: TRAP · "Just reinstall the agent?"]

> The trap: can we just reinstall the agent? Not first. The attacker who stopped it can stop it again. Contain first.

[VISUAL: Process tree draws itself: w3wp.exe → cmd.exe.]
[ON-SCREEN TEXT: Q2 · Parent-child chains]

> Question two. Suspicious parent and child processes. Word spawning PowerShell. Excel spawning mshta. A web server process, w3wp, spawning cmd.

[B-ROLL: Dark server rack, a single amber light blinking.]

> At 3:12 in the morning, w3wp on a public web server runs cmd, then whoami. The app team says the app sometimes runs scripts. That is a claim, not evidence. Check three things.

[VISUAL: Three ticks appear one by one: Baseline · Content · Origin.]

> Baseline: zero cmd children in thirty days. Content: whoami, then a query for domain admins. That is recon. Origin: the web server log shows a POST to a brand new page three seconds earlier. Verdict: web shell.

[ON-SCREEN TEXT: T1505.003 · Web Shell]

> Takeaway: a signed Microsoft binary is not proof of safety. Path, parent and context decide.

[VISUAL: A long Base64 string fills the screen, then the first eight characters glow amber.]
[ON-SCREEN TEXT: Q3 · powershell -enc]

> Question three. Encoded PowerShell on forty hosts in three minutes. Dash enc means the command is Base64 of UTF-16 little-endian text. Decode it offline, in two steps, and never run it.

[ZOOM: on "SQBFAFgA" → it decodes to "IEX".]

> A quick tell. Base64 that starts with S Q B F A F g A decodes to IEX, which means run this string. Here, it downloads a script from a lab address.

[ON-SCREEN TEXT: 4104 · on 21 of 40 hosts]

> Event 4104 records the real script text, but it is only switched on for half the hosts. So for the rest, you use command lines, proxy logs and logon events. The parent is the WMI provider host, and the account logs in from the wrong server. That is lateral execution, not a software deployment.

[VISUAL: Map of autostart locations as five tiles: Run key, Task, Service, WMI, Account.]
[ON-SCREEN TEXT: Q4 · Persistence]

> Question four. Persistence. Run keys and the Startup folder, scheduled tasks, new services, WMI subscriptions, and new accounts. Each one has its own event, and each event needs its audit setting turned on.

> The twist: you removed one Run key. Is the laptop clean? Only if the attacker never had admin. Here, a scheduled task running as SYSTEM appeared two minutes later. That means admin rights. Re-image it, and reset the credentials.

[VISUAL: lsass.exe in the centre; an arrow from C:\Users\Public\tools\pd64.exe points at it.]
[ON-SCREEN TEXT: Q5 · Sysmon 10 · GrantedAccess 0x1410]

> Question five. Credential dumping from LSASS. Watch Sysmon event 10, where the target is lsass and the access mask includes memory read, like hex 1410.

[VISUAL: 0x1410 splits into three amber blocks: 0x1000 · 0x0400 · 0x0010.]

> That is query limited, plus query, plus memory read. The twist: the tool is signed, but it runs from the Public folder. Signed is not approved. Treat every credential on that host as stolen.

[PAUSE]

> Next, three questions where L1 answers quietly fall apart. The sandbox, the heatmap, and the hour before ransomware.

---

## CH04 — Battleground 1: Malware, ATT&CK, Ransomware (05:10)

[VISUAL: A file icon "invoice_Q4.xlsm" with a lock and a law-firm envelope.]
[ON-SCREEN TEXT: Q6 · Static vs dynamic]

> Question six. Static versus dynamic analysis. Static means reading the file without running it: hash, file type, strings, macros, imports. Dynamic means running it in an isolated sandbox and watching what it does.

> The twist: the file came from a client's law firm, and your manager says, upload it to a public sandbox. Push back. Check the hash first. It costs nothing and leaks nothing. Then use the internal sandbox. A public upload can expose client data and warn the attacker.

[VISUAL: ATT&CK-style chain of six boxes lights up left to right.]
[ON-SCREEN TEXT: Q7 · ATT&CK coverage]

> Question seven. MITRE ATT&CK. Tactics are the why. Techniques are the how. Procedures are the exact way a group does it. Map a chain: phishing attachment, PowerShell, Run key, LSASS dump, RDP, encryption.

[VISUAL: A four-step ladder: Telemetry · Rule · Tested · Triaged. Two chain boxes turn amber.]

> Now the twist: find our gaps. Use four rungs. Is the data collected? Does a rule use it? Was it tested? Does someone triage it? A technique is covered only when all four answers are yes. A green heatmap is a claim, not proof.

[B-ROLL: Office at night, empty desks, a wall clock reading 18:05.]
[ON-SCREEN TEXT: Q8 · Friday 18:05]

> Question eight. Ransomware, before encryption. Friday, 18:05. AdFind runs on a file server. Four minutes later, an unknown remote support tool installs itself as a service. No encryption yet.

[SOUND: A soft clock tick under the next lines.]

> This is the best moment you will ever get. Page IR now. Check if the tool is on the approved list. Isolate both servers, and disable the account. Confirm that backups are immutable and separate.

[ON-SCREEN TEXT: T1490 · shadow copies deleted]

> The final warning signs are shadow copy deletion and recovery being switched off. If you wait for those, you are already late.

---

## CH05 — Mid-Video Recap (06:54)

[VISUAL: Eight small cards flip over one by one, one per question, each showing a two-word rule.]

> Quick recap before battleground two. Silence from an agent is evidence. A process chain is proven with baseline, content and origin. Decode, never run. Persistence needs its audit setting. Signed is not approved. Hash before upload. Coverage has four rungs. And precursors are your last clean chance.

[PAUSE]

> Now identity. This is where most L1 answers collapse, because the logs say success.

---

## CH06 — Battleground 2: Identity (07:21)

[VISUAL: Badge "BATTLEGROUND 2 · IDENTITY". Two key icons: one labelled NTLM hash, one labelled Kerberos ticket.]
[ON-SCREEN TEXT: Q9 · PtH vs PtT]

> Question nine. Pass-the-Hash and Pass-the-Ticket. Pass-the-Hash reuses a stolen NTLM hash. On the source machine, look for a logon type 9 with the logon process seclogo. On the targets, type 3 NTLM logons from that source.

> Pass-the-Ticket reuses a stolen Kerberos ticket. Look for service ticket requests from a host that never asked for that account's TGT.

[VISUAL: One workstation draws nine lines to nine servers within a 4-minute clock.]

> The twist: NTLM is everywhere here. So baseline per account. An admin account that always uses Kerberos from its admin workstation, suddenly using NTLM on nine servers in four minutes, stands out.

[ON-SCREEN TEXT: KRBTGT · reset twice · 10 h apart]

> And KRBTGT? Reset it only if its hash may be exposed. Reset it twice, at least ten hours apart, because the old key stays valid after one reset.

[VISUAL: World map. Pin in Mumbai at 10:02, pin in Frankfurt at 10:20, a dashed arc between them.]
[ON-SCREEN TEXT: Q10 · ~6,300 km in 18 min]

> Question ten. Impossible travel, but MFA passed. Mumbai at 10:02. Frankfurt at 10:20. About 6,300 kilometres in eighteen minutes. First, rule out VPN exits and location errors.

> Then compare the two sign-ins. Hosting network. No device ID. A new browser. And MFA satisfied by a claim already in the token. That is a session cookie stolen by an adversary-in-the-middle page. Three minutes later, an inbox rule starts hiding invoices. Revoke the sessions and tokens, not just the password.

[VISUAL: A phone screen. Push notifications stack up: 1, 2, 3 … 9. The ninth turns green.]
[ON-SCREEN TEXT: Q11 · T1621 · ≥5 pushes / 10 min (RECOMMENDED)]

> Question eleven. MFA fatigue. Nine pushes in thirteen minutes, and the user approves the ninth. A good starting alert is five or more pushes in ten minutes.

> Two minutes after the approval, the attacker registers their own authenticator. So remove that method, revoke the sessions, reset the password, and review every action since the approval. Then pivot on the source IP. It tried fourteen other accounts.

[VISUAL: Domain controller icon. Event 4662 card on the left, event 4624 card on the right, a teal line joins them at "Logon ID".]
[ON-SCREEN TEXT: Q12 · DCSync · 4662]

> Question twelve. DCSync. An attacker with replication rights asks a domain controller for password hashes, as if it were another domain controller. Look for event 4662 on domain controllers, with the two replication GUIDs you can see on screen.

[ON-SCREEN TEXT: 1131f6aa-… · 1131f6ad-…]

> The twist: it fires for the directory sync account, which is allowed to replicate. Allowed is not the same as normal. Event 4662 has no source IP. So take its Logon ID, and match it to the 4624 on the same domain controller.

[ZOOM: on source IP 10.40.8.66 next to expected 10.10.2.15.]

> The sync server is 10.10.2.15. This request came from a developer workstation. That is full domain compromise.

[PAUSE]

> Now the cloud, where one leaked key was used in seven minutes.

---

## CH07 — Battleground 2: Cloud and Detection Engineering (10:00)

[VISUAL: Two layers: "Provider: security OF the cloud" and "You: security IN the cloud".]
[ON-SCREEN TEXT: Q13 · Shared responsibility]

> Question thirteen. Shared responsibility. The provider secures the cloud itself. You secure what you put in it: identities, settings, and data. Most cloud breaches start on the customer side.

> In CloudTrail, watch root logins, new users and keys, policy changes, public buckets, and wide open security groups.

[ON-SCREEN TEXT: StopLogging · 02:10 UTC · T1562.008]

> The twist: StopLogging at 02:10 UTC. That call is itself logged. Restart logging, find the caller, and disable it. For the gap, CloudTrail event history still keeps ninety days of management events.

[VISUAL: Code repository page with one highlighted line, blurred key "AKIA…K7QP". A timer counts up to 7 minutes.]
[ON-SCREEN TEXT: Q14 · Key public for 6 days]

> Question fourteen. An access key sat in a public repository for six days. The first call came seven minutes after the commit. Deactivate the key first. Deleting the repo does not help, because forks and history keep it.

> Then search every API call made with that key, in every region. Here, it created a new user and a new key, then launched twenty-four GPU instances. So scope every identity the key created. And be honest. If data events were off, you cannot prove what was read.

[VISUAL: Sigma YAML appears line by line, each line highlighted as it is spoken.]
[ON-SCREEN TEXT: Q15 · Sigma · T1490]

> Question fifteen. Detection engineering means building rules like software: version control, review, testing and metrics. Sigma is an open YAML format for those rules. Say one out loud.

> Process creation. Image ends with vssadmin. Command line contains delete and shadows. Or WMIC, with shadowcopy and delete. Level high. Then test it: a safe replay in an authorized lab, and a backtest over thirty days of history, to estimate false positives.

[VISUAL: Big number "412" in amber shrinks and turns teal: "27".]
[ON-SCREEN TEXT: Q16 · 412 → 27 per week]

> Question sixteen. The noisy rule. Four hundred and twelve alerts a week, and leadership wants it switched off. Switching it off means zero coverage.

> Instead, study the false positives. Three hundred and eighty came from one signed backup agent, at one path, under one service account, on the backup hosts. Exclude that exact combination, never just a name. Result: twenty-seven alerts a week, and five out of five test attacks still caught. Every exclusion gets an owner and a review date.

[PAUSE]

> Battleground three is where interviews are decided. And it starts at 2 AM.

---

## CH08 — Battleground 3: Incident Response, 2 AM (12:21)

[VISUAL: Badge "BATTLEGROUND 3 · INCIDENT RESPONSE". A loop diagram: Prepare → Detect and analyse → Contain, eradicate, recover → Post-incident, with an arrow looping back.]
[ON-SCREEN TEXT: Q17 · NIST SP 800-61 Rev. 2 → Rev. 3 (2025)]

> Question seventeen. The incident response lifecycle. NIST SP 800-61 Revision 2 has four phases. Preparation. Detection and analysis. Containment, eradication and recovery. And post-incident activity.

> Revision 3, from 2025, maps incident response onto the six Cybersecurity Framework 2.0 functions: govern, identify, protect, detect, respond and recover. On shift, the flow is the same, and it loops. Find new persistence during eradication, and you go back to analysis.

[VISUAL: A ladder of containment steps, mildest at the bottom: Block IOCs, Disable account, Kill process, Restrict egress, Isolate.]
[ON-SCREEN TEXT: Q18 · Business refuses isolation]

> Question eighteen. Containment, when the business refuses to isolate the billing database. Offer a ladder. Block outbound traffic. Allow only the app servers in. Kill the process. Disable the account. Capture memory first, because the order of volatility says memory before disk.

> Get written risk acceptance from the business owner, and agree tripwires. Any outbound attempt, and you isolate fully.

[VISUAL: Browser mock-up of a fake sign-in page at hxxps://sso-example[.]test, then a session cookie icon sliding away.]
[ON-SCREEN TEXT: Q19 · Credentials entered 20 min ago]

> Question nineteen. A user typed their password into a phishing page twenty minutes ago, and the attacker's sign-in passed MFA. Contain the identity first. Revoke sessions and tokens. Reset the password. Check for new MFA methods. Then hunt inbox rules, forwarding, app consents and sent mail. Then find every other recipient. A password reset alone leaves the stolen session running.

[MUSIC: Drops to a low, tense drone.]
[B-ROLL: Dark operations room, one monitor flooding with file names ending in .locked.]
[ON-SCREEN TEXT: Q20 · 02:03 · FS-01]

> Question twenty. Two AM. A file server is renaming hundreds of files to dot locked. Isolate it now, and page IR. Do not wait for morning.

[ZOOM: on the process column: "System · PID 4".]

> But here is the twist. The process doing the renaming is System, process ID 4. That means the writes are arriving over the network. Share auditing, event 5145, names the account and the source workstation.

[VISUAL: Arrow from WS-MKT-058 (10.40.6.58) to FS-01. Both turn amber, then grey as they are isolated.]

> Isolate that workstation too. It is the real encryptor. Disable the account. Confirm the backups are immutable. And write down the time you noticed it, because the CERT-In clock starts there.

[PAUSE]

> Remember the account from the opening? It is time to solve it.

---

## CH09 — Battleground 3: Scenarios and Reporting (14:26)

[VISUAL: Return to the opening terminal line, now with a timeline underneath: 01:41 · 01:47 · 01:52 · 02:20.]
[ON-SCREEN TEXT: Q21 · svc_backup2]

> Question twenty-one. S V C backup 2, created at one forty-seven, and added to Domain Admins. Events 4720 and 4728 show who did it, and their Logon ID. Join that to 4624 on the same domain controller, and you get the source. A normal workstation, not the admin's usual one.

> Verify with the admin through a trusted channel. If they say, not me, their account is compromised. Disable the new account, reset the admin, and isolate the source.

[VISUAL: Three steps animate: 2,140 files → one 4.1 GB archive → upload arrow to a cloud icon.]
[ON-SCREEN TEXT: Q22 · 4.2 GB · T1567.002]

> Question twenty-two. 4.2 gigabytes to personal cloud storage, one week after the user resigned. Find the process, the data and the staging: 2,140 files read, one 4.1 gigabyte archive, then the upload. Bring in HR and legal, and do not tip off the user. If they say it was personal photos, that is a claim. Verify what left.

[VISUAL: Clock face. Hand moves from 02:10 to 08:10, a six-hour arc filling amber.]
[ON-SCREEN TEXT: Q23 · CERT-In 6 h · logs 180 days · GDPR 72 h · DPDP Act 2023]

> Question twenty-three. Chain of custody is the unbroken record of who collected, moved and stored each piece of evidence, with a hash at every step. In India, CERT-In wants reportable incidents within six hours of noticing them, and logs kept for 180 days. GDPR gives 72 hours, where it applies. The DPDP Act 2023 covers personal data breaches.

> Noticed at 02:10 IST? The report is due by 08:10. Someone designated files it. You hand them the facts, early.

[VISUAL: An escalation note. The first line highlights in amber: "Severity: High. Decision needed: …". Then labels "CONFIRMED" and "SUSPECTED" appear beside lines.]
[ON-SCREEN TEXT: Q24 · The escalation note]

> Question twenty-four. The escalation note. Put severity and the one decision you need in the first line. Write three lines for the CISO, then the detail for the IR lead. Label every statement as confirmed or suspected. And use one time zone.

---

## CH10 — Final Checklist and Close (16:15)

[VISUAL: Three columns, one per battleground. Each line gets a teal tick as it is spoken.]
[ON-SCREEN TEXT: Your L2 checklist]

> Here is your checklist. Battleground one. Silence is evidence. Decode, never run. Signed is not approved. Coverage has four rungs.

> Battleground two. MFA can pass and still fail. Join 4662 to 4624. Deactivate keys first. Tune without losing detection.

> Battleground three. Contain identity first. Find the real encryptor. Know your clocks. Separate facts from guesses.

[PAUSE]
[VISUAL: Comment icon with "Q1-Q24?" inside.]

> Which of these twenty-four twists would catch you out today? Tell me in the comments, with the question number.

[VISUAL: Next-episode card: "L3 · THREAT HUNTING + INCIDENT COMMAND".]

> Next time, we go one level up, to L3: threat hunting and incident command. See you there.

[MUSIC: Resolves and fades out over the end card.]
