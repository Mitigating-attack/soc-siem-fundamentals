# Ep3 — Execution and Defense Evasion Tests: PowerShell and Rundll32 · Full Speaker Script
The Blue Team Files | Atomic Red Team | Detection Validation — SOC Series · Episode 3 of 6 · Matches ep3-deck-content.md S01–S30 exactly
Voice: world-class trainer + SOC/SIEM expert, simple speakable English for freshers. Pace: 140 words per minute.
Narration words (spoken text only, stage cues excluded): 2,933 → 20:58 spoken at 140 wpm. Allow about 30 extra seconds for [PAUSE] beats; the final video runs about 21 minutes.
Spoken definitions: every section except S01, S02, S28, S29, S30 opens with a 48–55 word definition (first paragraph), then the example.
Stage cues: [POINT TO] [ASK THE ROOM] [PAUSE] [DEMO] [TRANSITION]. In the video, [ASK THE ROOM] means asking the viewer directly and holding a short beat before the answer. [DEMO] means screen capture from the isolated lab, synthetic hostnames only.
Synthetic data: LAB-WIN-01 (10.20.30.41), user LAB-WIN-01\labtester, ticket CHG-LAB-0612, marker text EP3-LAB-MARKER, ProcessGuid {7d2e4b19-3c5a-6761-1f02-00000000a410}, fleet WS-FIN-001 to WS-FIN-040 (10.20.40.0/24), times and .example addresses are all made up for training. No real test GUIDs or test counts are quoted. Everything runs only in an authorized, isolated lab, with controls on and benign marker commands only.

## Timing table

| Slide | Title | Words | Seconds | Cumulative |
|---|---|---|---|---|
| S01 | Execution and Defense Evasion: PowerShell and Rundll32 | 51 | 22 | 0:22 |
| S02 | What We Are Going to Learn | 74 | 32 | 0:54 |
| S03 | Signed Binary, No Malware File: Alert or Silence? | 117 | 50 | 1:44 |
| S04 | Overview: Two Tactics, Two Techniques | 105 | 45 | 2:29 |
| S05 | PowerShell as an Interpreter | 103 | 44 | 3:13 |
| S06 | PowerShell Flags Anatomy | 102 | 44 | 3:57 |
| S07 | Encoded Commands and Event 4104 | 101 | 43 | 4:40 |
| S08 | Fileless and In-Memory Execution: Detection View | 112 | 48 | 5:28 |
| S09 | Rundll32 Anatomy: DLL, Function | 102 | 44 | 6:12 |
| S10 | LOLBAS vs ATT&CK vs Atomic Test | 97 | 42 | 6:54 |
| S11 | Choosing a Safe Atomic for Each Technique | 103 | 44 | 7:38 |
| S12 | Expected Telemetry Map | 102 | 44 | 8:22 |
| S13 | Deep-Dive: One Sysmon Event 1, Field by Field | 103 | 44 | 9:06 |
| S14 | Examples: Four Verdicts from the Ladder | 101 | 43 | 9:49 |
| S15 | Benign Look-Alikes: Admin Tools | 99 | 42 | 10:31 |
| S16 | Scenario: PowerShell Atomic, End to End | 103 | 44 | 11:15 |
| S17 | Scenario: Rundll32 Atomic Verdict | 104 | 45 | 12:00 |
| S18 | Execution vs Defense Evasion | 103 | 44 | 12:44 |
| S19 | Sysmon Event 1 vs Security 4688 | 107 | 46 | 13:30 |
| S20 | 4104 vs 4103, and powershell.exe vs the Engine | 102 | 44 | 14:14 |
| S21 | Normal vs Abnormal: PowerShell and Rundll32 | 102 | 44 | 14:58 |
| S22 | Deep: Why Signed-Binary Alerts Are Noisy | 108 | 46 | 15:44 |
| S23 | Thresholds (RECOMMENDED) | 105 | 45 | 16:29 |
| S24 | Hunts: Encoded PowerShell and User-Path Rundll32 | 103 | 44 | 17:13 |
| S25 | Triage Playbook: PowerShell / Rundll32 | 105 | 45 | 17:58 |
| S26 | SOC Heads-Up: What Matters Most | 102 | 44 | 18:42 |
| S27 | Lab: One Marker Atomic per Technique | 113 | 48 | 19:30 |
| S28 | Quick Quiz | 84 | 36 | 20:06 |
| S29 | Recap: Back to Our Outcomes | 58 | 25 | 20:31 |
| S30 | Sources | 62 | 27 | 20:58 |
| **Total** | 30 slides | **2,933** | **1,258** | **20:58** |

Viewer questions with expected answers: Q1 S05, Q2 S13, Q3 S14, Q4 S15, Q5 S17, Q6 S20 (6 total).
Interview traps spoken or on slide: no malware file does not mean nothing ran (S03), Base64 is encoding, not encryption; 4104 shows the decoded text (S07, S28), no powershell.exe is not no PowerShell (S08, S20), the signature covers rundll32, not the DLL it loads (S09, S28), there is no LOLBAS technique ID; report the ATT&CK ID (S10), an EDR block is a prevented result; never disable EDR (S14, S28), rundll32 runs code but maps to T1218.011 under Defense Evasion (S18, S28), 4688 has no command line by default (S14, S19, S28), never tune or allowlist by binary name (S22), "probably the red team" is never a verdict (S25) (10 total).
Homework: S27 five-task lab. Episode 4 teaser: S30.

---

## S01 — Execution and Defense Evasion: PowerShell and Rundll32
Welcome back to The Blue Team Files. This is Episode 3 of our Atomic Red Team series for SOC analysts. Today there is no malware file. There are two programs that Microsoft wrote and signed, PowerShell and Rundll32. An attacker can use both to run code. Would your SOC see it?

## S02 — What We Are Going to Learn
[POINT TO] the six steps. By the end, you will be able to do six things. One, map Execution and Defense Evasion, with PowerShell and Rundll32 as our two techniques. Two, read PowerShell flags, encoded commands and rundll32 command lines. Three, choose the least-harmful atomic test. Four, know which events to expect. Five, judge each result with the verdict ladder. Six, act on it with thresholds, hunts, triage and a lab.

[TRANSITION] Let's start with a story.

## S03 — Signed Binary, No Malware File: Alert or Silence?
Execution means adversary-controlled code is running on a system. In this episode that code runs through tools Windows already ships and signs, like PowerShell and Rundll32. That matters because antivirus is good at spotting bad files, but here there may be no new bad file at all, only a trusted program doing unusual work.

Example one, synthetic. [POINT TO] the timeline. On LAB-WIN-01, an approved atomic starts PowerShell with an encoded marker. A minute later, a second approved atomic starts rundll32 with a lab test DLL. Antivirus stays quiet, because there is no malware file. [PAUSE] At 10:20, the PowerShell rule has fired, but rundll32 left events and no alert. Interview trap: no malware file does not mean nothing ran.

## S04 — Overview: Two Tactics, Two Techniques
A tactic is the adversary's goal, the why. A technique is how they reach that goal, the how. MITRE ATT&CK, the public knowledge base of attacker behaviour, groups techniques under tactics and gives each one an ID. Sub-techniques add a dot and a number, like point zero zero one, for one specific method.

[POINT TO] the left branch. TA0002 is Execution, running adversary code. Under it, T1059 point 001 is PowerShell. [POINT TO] the right branch. TA0005 is Defense Evasion, avoiding detection. Under it, T1218 point 011 is Rundll32, part of System Binary Proxy Execution. Atomic tests sit at the bottom. They show whether we actually see each technique.

## S05 — PowerShell as an Interpreter
An interpreter is a program that reads commands or script text and runs them directly, line by line, without building a separate program first. PowerShell is the interpreter built into Windows. It is also a full scripting language, so one tool can run a single command or a large automation script.

Admins use it every day for deployment and inventory. Attackers use it to run commands, discover, and download and run code, from disk or only in memory. [ASK THE ROOM] Question one: why not just block PowerShell? [PAUSE] Expected answer: it would break administration, and attackers can load the engine elsewhere. So we judge context instead.

## S06 — PowerShell Flags Anatomy
A command-line flag is an option you type after a program's name. It changes how the program starts or what it runs. PowerShell has many flags, and attackers like a few of them, because together they hide the window, skip safety settings and disguise the command text from anyone reading logs.

[POINT TO] the third column. NoProfile alone is common in admin scripts. WindowStyle Hidden means the user sees nothing. ExecutionPolicy Bypass matters less than people think, because execution policy is not a security boundary. EncodedCommand hides the text. Flags can be shortened, so hunt several spellings, and score the combination, not one flag.

## S07 — Encoded Commands and Event 4104
An encoded command is PowerShell text converted to Base64. Base64 is a way of writing any data using only letters, digits and two symbols. It is encoding, not encryption, so anyone can reverse it. PowerShell accepts this with the EncodedCommand flag, and the process log then shows only the encoded string.

Example two, a synthetic benign marker. [POINT TO] line five. Sysmon sees only Base64. [POINT TO] the last line. Event 4104, Script Block Logging, records the script as compiled, so it shows Write-Host EP3-LAB-MARKER in plain text. The decode lines are read-only; they never run the command. Interview trap: encoded does not mean invisible.

## S08 — Fileless and In-Memory Execution: Detection View
Fileless or in-memory execution means code runs inside a process's memory without first saving a new program file to disk. Antivirus that scans files has nothing new to scan. The evidence does not disappear, though. It moves from files to behaviour: process starts, loaded libraries, script text and network connections.

PowerShell can even run without powershell.exe, through the System.Management.Automation engine loaded by another process. But when enabled, 4104 and 4103 still log, and AMSI, the Antimalware Scan Interface, lets Defender inspect script content at run time; detections appear as Defender events 1116 and 1117. We name AMSI bypass only as a string to hunt. Interview trap: no powershell.exe is not no PowerShell.

## S09 — Rundll32 Anatomy: DLL, Function
Rundll32 is a signed Windows program that loads a DLL and calls one function inside it. A DLL, or dynamic-link library, is a file of code that other programs borrow. The command line names both, as the DLL name, a comma, then the function, so the comma is where you look.

[POINT TO] the comma. Normal use: shell32.dll, Control_RunDLL, opening a Control Panel applet. Abuse shapes: a DLL in a user folder, a fake extension, a function called by number, or script protocols such as javascript, which we name only as hunt strings. Interview trap: the signature covers rundll32, not the DLL it loads.

## S10 — LOLBAS vs ATT&CK vs Atomic Test
LOLBAS stands for Living Off The Land Binaries, Scripts and Libraries. It is a community catalogue of Microsoft-signed files that have useful functions an attacker can abuse, such as executing code or downloading files. Living off the land means using what is already installed instead of bringing your own tools.

[POINT TO] the Answers row. LOLBAS answers: what can this file do? ATT&CK answers: what behaviour is this? An atomic test answers: can we see it? Rundll32 appears in all three. Interview trap: there is no LOLBAS technique ID. Each entry maps to ATT&CK, so your report cites T1218.011.

## S11 — Choosing a Safe Atomic for Each Technique
The least-harmful atomic is the test that proves the telemetry you need with the smallest change, risk and cleanup burden. Atomic Red Team offers several tests for both of today's techniques, and they are not equal. Some are gentle and local. Others download tools or touch credentials. You choose the gentle one first.

Read ShowDetails for every candidate. Reject downloads, remote addresses, credential tools and anything that switches off a control. Prefer a local benign marker with clear cleanup. Then run CheckPrereqs, which only reads. If it says not met, stop and review. Write the chosen GUID and expected events into the ticket.

## S12 — Expected Telemetry Map
Expected telemetry is the list of events, with their source and key fields, that a test should create when logging works. You write this list before the run. Afterwards, you compare what really arrived in the SIEM against it, line by line. Every gap between the two lists is a finding.

[POINT TO] each row. Sysmon 1 gives the command line and parent. 4688 gives the process start. 4104 gives script text, decoded. 4103 gives cmdlets and parameters. Sysmon 7 shows DLL loads, and Sysmon 3 and 22 show network and DNS. Most rows depend on a config or policy you must check first.

## S13 — Deep-Dive: One Sysmon Event 1, Field by Field
Sysmon Event 1, called ProcessCreate, is written every time a process starts. Sysmon is a free Microsoft Sysinternals tool that adds detailed logging to Windows. Event 1 records the program path, the full command line, the parent process, the user, the integrity level, a unique process GUID and file hashes.

[ASK THE ROOM] Question two: which field do you read first? [PAUSE] Expected answer: ParentImage, because who launched it decides most verdicts. Here the parent is our operator console, which is normal. The command line shows the encoded marker. ProcessGuid is the pivot key that joins Sysmon 7, 3 and 22 events. PIDs get reused; GUIDs do not.

## S14 — Examples: Four Verdicts from the Ladder
The verdict ladder is how we label every test result honestly. A test was not run, or ran with no telemetry, or produced telemetry with no alert, or alerted but nobody triaged it, or was detected and triaged, or was prevented by a control. Each rung needs a different fix.

Example three: detected. Example four: rundll32 from Temp, telemetry but no alert. Example five: EDR blocked the test, so we record prevented and leave EDR on. [ASK THE ROOM] Question three: example six has only 4688, with a blank command line. Detection miss? [PAUSE] Expected answer: no, a logging gap. Fix the policy, then rerun.

## S15 — Benign Look-Alikes: Admin Tools
A benign look-alike is legitimate activity that shares the surface shape of an attack technique but has an approved owner and purpose. Every real environment is full of them. If your rule cannot tell them apart from an attack, analysts drown in false positives and start ignoring the alert entirely.

Example seven: the deployment agent runs PowerShell with Bypass on forty finance workstations, in a change window. Example eight: a user opens mouse settings, and rundll32 runs shell32, Control_RunDLL. [ASK THE ROOM] Question four: what would make example seven suspicious? [PAUSE] Expected answer: a different parent, an unsigned script, or no change ticket.

## S16 — Scenario: PowerShell Atomic, End to End
A validation scenario follows one approved test from ticket to verdict, recording each step, its time and its evidence. It is the story you would show an auditor or a hiring manager. If any step has no evidence, the verdict is weaker, so we write the times down as we go.

Example nine. [DEMO] At ten, ticket CHG-LAB-0612 approves one PowerShell marker test. At 10:05 we read ShowDetails; prereqs are met, nothing downloads. At 10:10 it runs. [POINT TO] 10:13: Sysmon 1 and 4104 arrive, and the encoded-PowerShell rule fires. Three minutes from run to alert. At 10:25 we triage, match the log, and record detected.

## S17 — Scenario: Rundll32 Atomic Verdict
A detection gap is a behaviour that your logs record but that no rule turns into an alert, so no analyst ever looks at it. Gaps are the most valuable thing an atomic test can find, because the data is already there. You only need a better rule, then a rerun.

Example ten. The rundll32 test uses a lab DLL shipped with the atomics, no web address. It runs from the user Temp folder. Sysmon 1 and 7 arrive. But the only rule needs rundll32 plus a network connection. [ASK THE ROOM] Question five: next action? [PAUSE] Expected answer: record telemetry-no-alert, write a user-path rule, clean up, rerun.

## S18 — Execution vs Defense Evasion
Execution is the adversary's goal of getting their code to run. Defense Evasion is the goal of avoiding detection or blocking while they do it. The two often appear in the same command line, which is why freshers mix them up. ATT&CK decides the mapping for each technique, not our feeling.

[POINT TO] the left cards. PowerShell sits under Execution; its evidence is the interpreter, script text and child processes. [POINT TO] the right cards. Rundll32 sits under Defense Evasion; its evidence is a trusted proxy, an odd DLL path or a masqueraded name. Interview trap: rundll32 runs code too, but we report T1218.011 under Defense Evasion.

## S19 — Sysmon Event 1 vs Security 4688
Sysmon Event 1 and Security Event 4688 both record a process starting. Sysmon Event 1 comes from the Sysmon service and its configuration file. Event 4688 comes from Windows Security auditing, when the Audit Process Creation policy is on. They look similar in a SIEM, but they carry very different detail.

[POINT TO] the command line row. Sysmon includes it. 4688 needs the extra policy, Include command line in process creation events. 4688 also has no hashes and no parent command line, and it uses PIDs, which get reused. Interview trap: 4688 does not log the command line by default. That is why example six looked like a miss.

## S20 — 4104 vs 4103, and powershell.exe vs the Engine
Script Block Logging, Event 4104, records the script text that PowerShell actually runs. Module Logging, Event 4103, records each command in the pipeline and the parameter values bound to it. Both live in the PowerShell Operational log, both must be enabled by policy, and both must be forwarded to the SIEM.

[ASK THE ROOM] Question six: which log reads the decoded text of an encoded command? [PAUSE] Expected answer: 4104. Second pair: powershell.exe is a process you see in Sysmon 1 and 4688. The engine, System.Management.Automation, can run inside another process with no powershell.exe at all, yet 4104 and Sysmon 7 still see it, if configured.

## S21 — Normal vs Abnormal: PowerShell and Rundll32
Normal activity matches the host's usual owner, parent process, file path and timing. Abnormal activity breaks one or more of those patterns. Neither PowerShell nor rundll32 is suspicious by itself. What makes an event worth investigating is the combination of who started it, from where, with what arguments, and when.

Read across each row. PowerShell from a deployment agent is normal; from Word or a browser, investigate. Rundll32 loading a System32 DLL is normal; from AppData or Temp, investigate. No arguments, an ordinal, or javascript and mshtml strings are hunt patterns. Even vendor updaters can live in AppData, so check the signer.

## S22 — Deep: Why Signed-Binary Alerts Are Noisy
Detection engineering is the repeatable loop of writing, testing, tuning and retesting rules until they catch a behaviour with acceptable noise. It treats a rule like code. Each rule has a version, an owner and a test that proves it works, and that test can be the same atomic you already approved.

Why are signed-binary alerts noisy? Controls trust Microsoft signatures, and may not account for proxy execution. So a name-only rule floods, and a name-only allowlist blinds. [POINT TO] step three. Tune by parent, path, arguments, user, children and network. Then rerun the atomic and confirm the alert, and silence on look-alikes. Interview trap: never tune by binary name.

## S23 — Thresholds (RECOMMENDED)
A threshold is the limit that turns a measurement into a decision, such as when an encoded command becomes an alert. The values on this slide are recommended starting points from SIEM practice, not vendor-official numbers. You tune them with your own baseline data before switching them on across the whole fleet.

Encoded PowerShell from any parent not on the allowlist: alert, because interactive admins rarely need encoding. Three or more risky flags together: alert, because stacking is tradecraft. Base64 of 500 characters or more. Rundll32 from user paths unless the signer is allowlisted. Rundll32 with no arguments. And 4104 should arrive within five minutes.

## S24 — Hunts: Encoded PowerShell and User-Path Rundll32
A hunt is an analyst-written search that looks for evidence proactively, instead of waiting for an existing rule to alert. Hunts are also how you check an atomic test by hand. If the hunt finds the test but no rule fired, you have found a detection gap worth fixing.

Caveat first: in QRadar, Command Line is often a custom property, named differently per log source, and empty if 4688 command-line logging is off. Hunt one finds PowerShell with encoded-command flags in the last day. Hunt two, Sigma-style, finds rundll32 running a DLL from AppData, Temp or Downloads. Allowlist by parent path and signer.

## S25 — Triage Playbook: PowerShell / Rundll32
A triage playbook is an ordered list of checks an analyst follows to classify an alert and decide escalation or containment. Ordered matters. Each step either closes the question or raises it, and every step has a clear condition that tells you to stop and escalate to the next level.

One: is it our test? Ticket, lab host and execution log must all match. Two: parent and user; Office or browser parent means escalate now. Three: decode or read 4104. Four: DLL path, extension and signer. Five: children and network; a rare destination means isolate per playbook. Probably the red team is never a verdict.

## S26 — SOC Heads-Up: What Matters Most
A heads-up is a short warning about the mistakes that most often cause wrong verdicts, unsafe tests or overstated coverage claims. These are the points interviewers love to probe and the points that hurt real SOCs most. If you remember only one slide from this episode, make it this one.

Signed is not safe. Logging first: 4104, 4103 and the 4688 command line before any verdict. Decode, don't guess. Least harm: benign marker atomics only, no payloads, no bypass tests. Controls on: an EDR block is a prevented result, recorded honestly. Signed binary, unsigned intent. Context decides.

[TRANSITION] Now it is your turn.

## S27 — Lab: One Marker Atomic per Technique
A hands-on lab is a guided exercise where you run and check something yourself, step by step, in an isolated environment. For this episode, that means your own authorized lab, with written permission from its owner, a fresh snapshot, and every security control switched on exactly as it would be in production.

Homework, five tasks. Enable 4104, 4103 and the 4688 command line. Run ShowDetails on both techniques and pick one benign-marker test each. CheckPrereqs, then run each single test by GUID with an execution log. Find Sysmon 1, 4688 and 4104 in your SIEM. Clean up, verify, and fill two register rows. If a test downloads or weakens a control, reject it.

## S28 — Quick Quiz
Five questions. I will pause after each one. Question one: which event shows the decoded text of an encoded command? [PAUSE] Answer: 4104, Script Block Logging. Question two: 4688 fired with a blank command line. Miss? [PAUSE] Answer: no, a logging gap; enable the command-line policy and rerun. Question three: which tactic holds T1218.011? [PAUSE] Answer: Defense Evasion, TA0005. Question four: can we allowlist rundll32 by name? [PAUSE] Answer: no; tune by parent, path and arguments. Question five: EDR blocked your atomic. [PAUSE] Answer: record prevented, keep EDR on.

## S29 — Recap: Back to Our Outcomes
[POINT TO] each line. We mapped PowerShell to Execution and Rundll32 to Defense Evasion, and read flags, encoding and the DLL-comma-function pattern. We chose the least-harmful atomic and separated LOLBAS from ATT&CK. We compared Sysmon 1 with 4688, and 4104 with 4103. We judged results with the verdict ladder and look-alikes. And we built thresholds, hunts, triage and a lab.

## S30 — Sources
Our sources are MITRE ATT&CK for both techniques, atomicredteam.io, the LOLBAS project, and Microsoft's Sysmon and PowerShell logging documentation. Tests and commands change, so always read the live YAML. Next time, in Episode 4, we test persistence, discovery and credential access, including Run keys, scheduled tasks and the most careful test of the series, LSASS. Do your homework, and see you there.
