# Ep4 — Persistence, Discovery and Credential Access Tests · Full Speaker Script
The Blue Team Files | Atomic Red Team | Detection Validation — SOC Series · Episode 4 of 6 · Matches ep4-deck-content.md S01–S30 exactly
Voice: world-class trainer + SOC/SIEM expert, simple speakable English for freshers. Pace: 140 words per minute.
Narration words (spoken text only, stage cues excluded): 2,937 → 20:55 spoken at 140 wpm. Allow about 30 extra seconds for [PAUSE] beats; the final video runs about 21 minutes.
Spoken definitions: every section except S01, S02, S28, S29, S30 opens with a 48–55 word definition (first paragraph), then the example.
Stage cues: [POINT TO] [ASK THE ROOM] [PAUSE] [DEMO] [TRANSITION]. In the video, [ASK THE ROOM] means asking the viewer directly and holding a short beat before the answer. [DEMO] means screen capture from the isolated lab, synthetic hostnames only.
Synthetic data: LAB-WIN-01 (10.20.30.41), LAB-WIN-02 (10.20.30.42), user LAB-WIN-01\labtester, ticket CHG-LAB-0714, marker text EP4-LAB-MARKER, Run value EP4LabMarker, task EP4LabTask, fleet WS-FIN-001 to WS-FIN-040 (10.20.40.0/24), vendor names Example Chat Ltd, ExampleBackup and LabEDR, times and .example addresses are all made up for training. No real test GUIDs or test counts are quoted. Everything runs only in an authorized, isolated lab, with controls on and benign marker commands only. LSASS is taught as detection and a decision gate only; no credential-dumping commands appear anywhere.

## Timing table

| Slide | Title | Words | Seconds | Cumulative |
|---|---|---|---|---|
| S01 | Persistence, Discovery and Credential Access | 50 | 21 | 0:21 |
| S02 | What We Are Going to Learn | 80 | 34 | 0:55 |
| S03 | Reboot the Lab: Does the Marker Return? | 110 | 47 | 1:42 |
| S04 | Overview: Three Tactics, Four Techniques | 99 | 42 | 2:24 |
| S05 | Persistence: Surviving Reboot and Logon | 108 | 46 | 3:10 |
| S06 | Run Keys and Startup Folders | 105 | 45 | 3:55 |
| S07 | Scheduled Task Anatomy and Event 4698 | 105 | 45 | 4:40 |
| S08 | Discovery: Five Techniques | 106 | 45 | 5:25 |
| S09 | LSASS: High Caution, Decision Gate | 107 | 46 | 6:11 |
| S10 | Expected Telemetry Map | 104 | 45 | 6:56 |
| S11 | Deep-Dive: One Sysmon 13, Field by Field | 98 | 42 | 7:38 |
| S12 | Cleanup Verification Discipline | 108 | 46 | 8:24 |
| S13 | Examples: Four Lab Results | 115 | 49 | 9:13 |
| S14 | Benign Look-Alikes: Updater and Backup | 105 | 45 | 9:58 |
| S15 | Discovery: One Command vs a Burst | 101 | 43 | 10:41 |
| S16 | Scenario: Persistence Atomic, End to End | 102 | 44 | 11:25 |
| S17 | Scenario: LSASS Access Alert Triage | 108 | 46 | 12:11 |
| S18 | Run Key vs Scheduled Task | 108 | 46 | 12:57 |
| S19 | HKCU vs HKLM, and 4698 vs 106 | 110 | 47 | 13:44 |
| S20 | Discovery Burst and LSASS Access Shapes | 101 | 43 | 14:27 |
| S21 | Normal vs Abnormal Autostarts | 99 | 42 | 15:09 |
| S22 | Deep: Baselines, Diffs and Masquerading | 96 | 41 | 15:50 |
| S23 | Thresholds (RECOMMENDED) | 98 | 42 | 16:32 |
| S24 | Hunts: Run-Key Writes and LSASS Access | 100 | 43 | 17:15 |
| S25 | Triage Playbook: Autostart and LSASS | 101 | 43 | 17:58 |
| S26 | SOC Heads-Up: What Matters Most | 97 | 42 | 18:40 |
| S27 | Lab: One Persistence Atomic, Verified | 100 | 43 | 19:23 |
| S28 | Quick Quiz | 92 | 39 | 20:02 |
| S29 | Recap: Back to Our Outcomes | 60 | 26 | 20:28 |
| S30 | Sources | 64 | 27 | 20:55 |
| **Total** | 30 slides | **2,937** | **1,255** | **20:55** |

Viewer questions with expected answers: Q1 S05, Q2 S06, Q3 S09, Q4 S11, Q5 S14, Q6 S17, Q7 S21 (7 total).
Interview traps spoken or on slide: "-Cleanup ran" is not "verified clean" (S03, S28), persistence does not need admin; HKCU Run and the user Startup folder need only user rights (S06, S28), no 4698 does not prove no task; it needs Audit Other Object Access Events (S07, S28), "it's only a lab" is not authorization for an LSASS test (S09), cleanup creates its own 4699 and Sysmon 12 events; do not report them as an attack (S12), one whoami is not an incident (S15), an HKLM Run write means someone already had admin (S19), never exclude LSASS access by process name alone (S20, S28), name-only allowlists fail against masquerading (S22), "probably the red team" is never a verdict (S25) (10 total).
Quiz answers: S28. Homework: S27 five-task lab. Episode 5 teaser: S30.

---

## S01 — Persistence, Discovery and Credential Access
Welcome back to The Blue Team Files. This is Episode 4 of our Atomic Red Team series for SOC analysts. Here is today's question. You install a test in the lab, then you reboot. Does the test marker come back by itself? And if it does, would your SOC know?

## S02 — What We Are Going to Learn
[POINT TO] the six steps. By the end, you will be able to do six things. One, map three tactics: Persistence, Discovery and Credential Access. Two, read Run keys, Startup folders, scheduled task records and the basics of LSASS. Three, choose the least-harmful test, and know when not to run one at all. Four, know which events to expect. Five, verify that every test is really gone. Six, act, with look-alikes, thresholds, hunts, triage and a lab.

[TRANSITION] Let's start with a reboot.

## S03 — Reboot the Lab: Does the Marker Return?
Persistence means an adversary keeps access to a system across reboots, logoffs and even password changes, without having to break in again. Think of it as a key the attacker hides under the doormat. For a SOC, persistence matters because it is the difference between a one-time event and an attacker who keeps coming back.

Example one, synthetic. [POINT TO] the timeline. At 09:05, an approved atomic drops a marker shortcut in the Startup folder of LAB-WIN-01. We reboot. At 09:14, the tester logs on, and the marker runs again by itself. [PAUSE] The SIEM shows nothing; Sysmon never watched Startup paths. Verdict: ran-no-telemetry. Interview trap: Cleanup ran does not mean verified clean.

## S04 — Overview: Three Tactics, Four Techniques
A tactic is the adversary's goal, the why. A technique is how they reach that goal, the how. MITRE ATT&CK, the public knowledge base of attacker behaviour, groups techniques under tactics and gives each an ID. Today we cover three tactics, and every one of them looks a lot like normal admin work.

[POINT TO] the first branch. TA0003, Persistence: T1547 point 001, Run Keys and Startup Folder, and T1053 point 005, Scheduled Task. TA0007, Discovery: a family of five, led by T1087, Account Discovery. TA0006, Credential Access: T1003 point 001, LSASS Memory. Note that T1547.001 also sits under Privilege Escalation.

## S05 — Persistence: Surviving Reboot and Logon
An autostart location is any place Windows reads at boot or at logon to start programs automatically, without the user clicking anything. Windows has many of these places, because real software needs them. Updaters, chat apps and backup agents all start this way, and that is exactly why attackers like hiding there too.

Run keys and Startup folders run a program at user logon, with that user's permissions. Scheduled tasks run on a trigger, as the account they name. [ASK THE ROOM] Question one: why can't we simply block Run keys? [PAUSE] Expected answer: real software needs them, and MITRE notes this abuse is hard to prevent. So we detect, using context.

## S06 — Run Keys and Startup Folders
A Registry Run key is a location in the Windows registry whose values name programs that start automatically when a user logs on. The registry is the Windows settings database. It has hives. HKCU means HKEY Current User, settings for the signed-in user. HKLM means HKEY Local Machine, settings for the whole computer.

[POINT TO] the table. Run starts the program at every logon. RunOnce starts it at the next logon only, then the entry is removed. Startup folders do the same job with a file. [ASK THE ROOM] Question two: which rows need no admin rights? [PAUSE] Expected answer: the three current-user rows. Interview trap: persistence does not need admin.

## S07 — Scheduled Task Anatomy and Event 4698
A scheduled task is a saved Windows job that runs a program when a trigger happens, such as a logon, startup or a set time. Every task has three parts to read: the trigger, when it runs; the action, what it runs; and the principal, the account it runs as.

[POINT TO] the record. Security event 4698, a scheduled task was created, synthetic. Task Name, EP4LabTask. Inside the nested XML, the trigger is a logon, the principal is labtester, and the action is cmd.exe echoing our marker. Interview trap: no 4698 does not prove no task. It appears only when Audit Other Object Access Events is enabled.

## S08 — Discovery: Five Techniques
Discovery means the adversary gathers knowledge about the system and the internal network. Before attackers move or steal, they look around: who am I, which accounts exist, who is an admin, what is the network. MITRE groups this under tactic TA0007. The hard part for a SOC is that admins ask the same questions.

[POINT TO] the table. T1087 finds accounts. T1033 finds who is logged on. T1016 reads network settings; MITRE names arp, ipconfig, nbtstat and route. T1069 finds group members. T1082 reads system information. Each command alone is usually admin work. A burst, an odd order, a rare parent or the wrong user makes it suspicious.

## S09 — LSASS: High Caution, Decision Gate
LSASS stands for Local Security Authority Subsystem Service. It is the Windows process lsass.exe, and it checks logons and enforces security policy. While users are signed in, it keeps credential material in its memory. That is why attackers want to read that memory, and why we treat every LSASS test with extreme caution.

This series gives no dump commands. [ASK THE ROOM] Question three: why not just dump LSASS to prove detection? [PAUSE] Expected answer: a dump is a file full of secrets, and safer proof usually exists. [POINT TO] step one. Can a vendor simulation or telemetry review prove it? Use that. Otherwise: separate written authorization, isolated lab, synthetic accounts, snapshot revert.

## S10 — Expected Telemetry Map
Telemetry is the stream of event records that sensors send to your SIEM, showing what happened on a host and when. Sysmon, short for System Monitor, is a free Microsoft tool that writes detailed process, file and registry events. It only records what its configuration asks for, and only helps if forwarded.

[POINT TO] column two. Run key: Sysmon 13, value set. Startup folder: Sysmon 11, file create. Scheduled task: 4698, 4702 and TaskScheduler 106. LSASS: Sysmon 10, process access. Discovery: Sysmon 1, or 4688. If one is missing, your first verdict is a logging gap. Scope registry rules to autostart keys, or the SIEM floods.

## S11 — Deep-Dive: One Sysmon 13, Field by Field
Sysmon Event 13 records a registry value being set. It tells you which process wrote the value, which key and value name were changed, and what data was written. For persistence, that data is the most important part, because it is the exact command Windows will run at the next logon.

[POINT TO] Image. The writer is reg.exe; installers normally use msiexec or a signed updater. [POINT TO] TargetObject. It ends in Run, value EP4LabMarker. HKU plus a SID is how Sysmon shows HKCU. [ASK THE ROOM] Question four: which field tells you what will run at logon? [PAUSE] Expected answer: Details. Here, our harmless marker.

## S12 — Cleanup Verification Discipline
Cleanup verification means proving, with fresh checks, that everything a test created is really gone, and then recording who checked it and when. Running a cleanup command is not the same thing. Cleanup can fail quietly, a name can be wrong, or a second copy can exist. Persistence outlives the test if forgotten.

Before install, write the register row. After Cleanup, prove absence. [POINT TO] the checks. Run value: not found. Task: not found. Startup folder: no marker. Then diff Autoruns against your baseline, and log verified-clean with the time. Snapshot rollback is the backstop, not the plan. Interview trap: cleanup creates its own events, 4699 and Sysmon 12 delete.

## S13 — Examples: Four Lab Results
A verdict ladder grades each test result in order: not run, ran with no telemetry, telemetry with no alert, alert with no triage, detected, or prevented by controls. It stops us from saying only pass or fail. Each step tells the team exactly what to fix next, whether logging, a rule, or the triage process.

Example two: the Run value alerted in three minutes and was triaged. Detected. [POINT TO] Example three. The 4698 arrived with full XML, but no rule read it. Telemetry-no-alert, the most common gap. Example four: the vendor's LSASS simulation was blocked. Prevented; record it, never disable controls. Example five: value gone, diff clean, logged 10:28. Card five: alert-no-triage means nobody opened it.

## S14 — Benign Look-Alikes: Updater and Backup
A benign look-alike is normal activity that produces the same events as an attack technique. The event alone cannot tell them apart. Only context can: where the program lives, who signed it, how many hosts have it, which process created it, and whether a change record explains it. Learn the look-alikes before alerting.

Example six: a new HKCU Run value on WS-FIN-012, pointing into local AppData. [ASK THE ROOM] Question five: what makes it benign? [PAUSE] Expected answer: signed by Example Chat Ltd, present on 38 of 40 hosts, in the vendor's install path. Example seven: a nightly backup task as SYSTEM, created by msiexec during a change. Benign.

## S15 — Discovery: One Command vs a Burst
A discovery burst is several different discovery commands run close together by one user or one parent process, mapping the host step by step. One command answers one question. A burst answers many in a row, and that pattern is what hands-on-keyboard attackers and automated tools leave behind after they land.

Example eight: at 09:10, a helpdesk engineer runs whoami on WS-FIN-007, inside a ticket. Benign. Example nine, from a discovery atomic. [POINT TO] the timeline. whoami, net user, net localgroup, ipconfig, arp, route, systeminfo. Seven commands in seventy seconds. The burst rule fired: detected. Interview trap: one whoami is not an incident.

## S16 — Scenario: Persistence Atomic, End to End
A persistence test lifecycle has fixed stages: record, install, trigger, detect, clean up, verify absence, and record the verdict with the verified-clean time. Skipping any stage leaves a gap. Skip the first record and nobody knows what to remove. Skip verification and the test may quietly become a real backdoor on the lab host.

[DEMO] [POINT TO] 10:00: the register row exists first. 10:05: reg.exe writes the Run value, Sysmon 13. 10:08: the rule alerts, and L1 matches ticket and host. 10:14: at logon, Sysmon 1 shows the marker. 10:20: cleanup, with an expected Sysmon 12 delete. 10:28: three checks clean. Verdict: detected and verified-clean.

## S17 — Scenario: LSASS Access Alert Triage
Triage is the first structured review of an alert. In a few minutes, the analyst decides whether it is benign, an approved test, or a real incident, and what happens next. Good triage follows fixed steps, so two analysts on two shifts reach the same verdict from the same evidence, every single time.

WS-FIN-022, 15:41, Sysmon 10 on lsass.exe. No ticket, not a lab host: treat it as real. The source is unsigned, in the Users Public folder. [ASK THE ROOM] Question six: what would make it benign? [PAUSE] Expected answer: a signed agent in its real path, with a limited mask. Here the mask is 0x1410. Escalate to IR and isolate.

## S18 — Run Key vs Scheduled Task
A trigger is the condition that makes an autostart run. For a Run key, the trigger is always a user logon. For a scheduled task, you choose: a logon, a system startup, a time of day, or an event. That one difference changes when the code runs, as whom, and which logs record it.

[POINT TO] the left side. A Run key fires at logon, as that user, and leaves Sysmon 13. [POINT TO] the right side. A task fires on its trigger, as any principal including SYSTEM, and leaves 4698 to 4702, TaskScheduler 106, 140 and 141, and a file under System32 Tasks. A task can run with nobody logged on.

## S19 — HKCU vs HKLM, and 4698 vs 106
A log source is the specific Windows log or sensor that records an event. Each source has its own on-switch, its own fields and its own retention. Two sources can describe the same action very differently, so an analyst must know which source to search, and what each one can and cannot show.

HKCU affects one user and needs no admin. HKLM affects everyone and needs admin. Interview trap: an HKLM Run write means someone already had admin; ask how. [PAUSE] 4698 lives in the Security log, needs the audit policy, and carries full XML. Event 106 lives in the TaskScheduler Operational log, often off or small. Enable and forward it.

## S20 — Discovery Burst and LSASS Access Shapes
An access mask is the number in the Sysmon 10 GrantedAccess field. It lists which rights one process asked for when it opened another process. Different masks mean different intentions. Asking for limited information is everyday behaviour. Asking to read another process's memory is much rarer, and on LSASS it is serious.

[POINT TO] the discovery rows. One command in a ticket is normal; five in minutes from a script host is not. [POINT TO] the Sysmon 10 rows. 0x1000 is query-limited, commonly benign. 0x1010 or 0x1410 is a memory-read shape. Interview trap: never exclude by process name alone; a renamed file wears any name.

## S21 — Normal vs Abnormal Autostarts
A baseline is a recorded, known-good snapshot of what normally exists or happens in your environment. For autostarts, that means the list of Run values, Startup files and scheduled tasks on a clean, approved system. Without a baseline, every entry looks new; with one, only the real changes stand out.

[POINT TO] the normal side: OneDrive, Teams, updaters, SCCM, Intune and backup tasks. [POINT TO] the abnormal side: a value pointing into Temp, a user shell creating a SYSTEM task, an unsigned process reading LSASS. [ASK THE ROOM] Question seven: first check on a new Run value? [PAUSE] Expected answer: where it points, and who signed it.

## S22 — Deep: Baselines, Diffs and Masquerading
An autostart inventory diff compares today's full list of everything set to start automatically with a trusted earlier list. Anything added or removed stands out. Microsoft's Autoruns tool can export this list, including Run keys, Startup folders and scheduled tasks, so you can diff a host against its clean baseline.

Example ten, LAB-WIN-02. A weekly diff found EP4LabTask2, two weeks after a run. Cleanup had errored; nobody verified. [PAUSE] That is a lab backdoor. [POINT TO] step four. A value named OneDriveUpdate pointing into Temp is not OneDrive. Interview trap: name-only allowlists fail. Allowlist by path, signer and parent.

## S23 — Thresholds (RECOMMENDED)
A threshold is the limit that turns a measurement into a decision, such as when a new autostart entry becomes an alert. Good thresholds come from your own baseline. The values on this slide are recommended starting points from SOC experience, labelled RECOMMENDED. They are not vendor-official numbers, so tune them before fleet-wide use.

[POINT TO] the rationale column. New Run value in AppData or Temp: alert unless allowlisted. Run write by reg, PowerShell or cmd outside a change window: alert. Script-action task: alert. Five discovery commands in ten minutes. Memory-read mask on LSASS: high. Verified clean within thirty minutes.

## S24 — Hunts: Run-Key Writes and LSASS Access
A hunt is an analyst-written search that looks for evidence proactively, instead of waiting for an existing rule to fire. Hunts are also how we test new rule ideas before they go live. Each hunt here comes with a caveat, because field names and data sources differ from one SIEM setup to another.

Caveat first: in QRadar, these fields are often custom properties, and names vary by parser. [POINT TO] Hunt one: Sysmon 13 Run writes whose data points into AppData or Temp. [POINT TO] Hunt two, Sigma-style: LSASS access with a memory-read mask, excluding the real EDR path. Add signer checks in production.

## S25 — Triage Playbook: Autostart and LSASS
A triage playbook is an ordered list of checks an analyst follows to classify an alert and decide on escalation or containment. Order matters. The cheapest, fastest check comes first, and every step has a clear condition that says stop here and escalate now. Playbooks turn personal judgement into a repeatable team process.

Step one: ticket, host, register row and time all match? Test. Step two: a shell or Office parent goes to L2. Step three: path, signer, prevalence. Step four: memory-read on LSASS goes to IR now. Step five: scope and record. Probably the red team is never a verdict.

## S26 — SOC Heads-Up: What Matters Most
A heads-up is a short warning about the mistakes that most often cause wrong verdicts, unsafe tests or overstated coverage claims. These are the points interviewers love to probe and the points that hurt real SOCs most. If you remember only one slide from this episode, make it this one.

Record first. Verify, don't assume. Expect cleanup noise: 4699 and Sysmon 12 delete are yours. LSASS is a gate, not a test. Context decides: path, signer, parent, user, window, baseline. If you did not verify it is gone, it is not gone.

[TRANSITION] Now it is your turn.

## S27 — Lab: One Persistence Atomic, Verified
A hands-on lab is a guided exercise where you run and check something yourself, step by step, in an isolated environment. For this episode, that means your own authorized lab, with written permission from its owner, a fresh snapshot, and every security control switched on exactly as it would be in production.

Homework. ShowDetails on T1547.001; read the YAML; pick one benign-marker test. Write the register row first. Run that one test by GUID and find Sysmon 13. Clean up, then verify three ways: query, Autoruns diff, reboot and log on. For LSASS, write your gate decision only. Run nothing.

## S28 — Quick Quiz
Five questions. I will pause after each one. Question one: which Sysmon event shows a Run-key value being set? [PAUSE] Answer: Event 13. Question two: no 4698 after a task atomic. A miss? [PAUSE] Answer: not yet; check the audit policy and TaskScheduler 106 first. Question three: does HKCU Run need admin? [PAUSE] Answer: no. Question four: 0x1000 on lsass.exe from a signed EDR in its real path. Alert? [PAUSE] Answer: usually benign; allowlist by path, signer and mask, never by name. Question five: Cleanup finished without errors. Verified clean? [PAUSE] Answer: not until you prove absence.

## S29 — Recap: Back to Our Outcomes
[POINT TO] each line. We mapped Persistence, Discovery and Credential Access, and read Run keys, Startup folders, task XML and LSASS basics. We chose the least-harmful marker test and put LSASS behind a decision gate. We saw Sysmon 13, 11, 10 and 1, and 4698 versus 106. We verified cleanup three ways. And we built look-alikes, thresholds, hunts, triage and a lab.

## S30 — Sources
Our sources are MITRE ATT&CK for all four techniques and the Discovery tactic, atomicredteam.io, and Microsoft's documentation for Sysmon, Autoruns and the 4698 audit events. Tests change, so always read the live YAML. Next time, in Episode 5, we turn single tests into a full detection validation workflow: picking tests from threat intel, Navigator layers, SIEM evidence and honest coverage metrics. See you there.
