# Ep1 — Atomic Red Team Foundations · Full Speaker Script
The Blue Team Files | Atomic Red Team | Detection Validation — SOC Series · Episode 1 of 6 · Matches ep1-deck-content.md S01–S30 exactly
Voice: world-class trainer + SOC/SIEM expert, simple speakable English for freshers. Pace: 140 words per minute.
Narration words (spoken text only, stage cues excluded): 2,825 → 20:11 spoken. Allow about 30 extra seconds for [PAUSE] beats; final video about 20–21 minutes.
Spoken definitions: every section except S01, S02, S28, S29, S30 opens with a 48–55 word definition (first paragraph), then the example.
Stage cues: [POINT TO] [ASK THE ROOM] [PAUSE] [TRANSITION]. In the video, [ASK THE ROOM] means asking the viewer directly and holding a short beat before the answer.
Synthetic data: LAB-WIN-01 (10.20.30.41), LAB-LNX-01 (10.20.30.42), FIN-WS-07, change tickets and times are all made up for training. Nothing is executed in this episode.

## Timing table

| Slide | Title | Words | Seconds | Cumulative |
|---|---|---|---|---|
| S01 | Atomic Red Team Foundations | 63 | 27 | 0:27 |
| S02 | What We Are Going to Learn | 79 | 34 | 1:01 |
| S03 | The Alert That Never Fired | 101 | 43 | 1:44 |
| S04 | Rules of Engagement Before Any Test | 107 | 46 | 2:30 |
| S05 | Atomic Red Team at a Glance | 90 | 39 | 3:09 |
| S06 | What Is an Atomic Test? | 84 | 36 | 3:45 |
| S07 | Where Tests Live: The atomics/ Folder | 83 | 36 | 4:21 |
| S08 | Anatomy of One Test: The YAML | 96 | 41 | 5:02 |
| S09 | Deep-Dive: Field by Field (1 of 2) | 88 | 38 | 5:40 |
| S10 | Deep-Dive: Field by Field (2 of 2) | 97 | 42 | 6:22 |
| S11 | Mapping to MITRE ATT&CK | 85 | 36 | 6:58 |
| S12 | Series Preview: Techniques We Will Meet | 92 | 39 | 7:37 |
| S13 | Executors and Platforms | 87 | 37 | 8:14 |
| S14 | Read Before You Run | 93 | 40 | 8:54 |
| S15 | Scenario: Purple Lab Morning on LAB-WIN-01 | 129 | 55 | 9:49 |
| S16 | Atomic Tests vs Adversary Emulation | 95 | 41 | 10:30 |
| S17 | Atomic Test vs Penetration Test | 93 | 40 | 11:10 |
| S18 | Visibility vs Detection vs Prevention | 96 | 41 | 11:51 |
| S19 | Normal Test Activity vs Abnormal Activity | 99 | 42 | 12:33 |
| S20 | One Test Is Not Coverage | 93 | 40 | 13:13 |
| S21 | Telemetry-First Thinking | 97 | 42 | 13:55 |
| S22 | The Purple Team Loop | 92 | 39 | 14:34 |
| S23 | Validation Thresholds (RECOMMENDED) | 96 | 41 | 15:15 |
| S24 | Hunts: Find the Test, Check the Rule | 96 | 41 | 15:56 |
| S25 | Triage Playbook: Atomic-Looking Alert | 100 | 43 | 16:39 |
| S26 | SOC Heads-Up: What Matters Most | 94 | 40 | 17:19 |
| S27 | Lab: Read-Only YAML Exercise | 111 | 48 | 18:07 |
| S28 | Quick Quiz | 108 | 46 | 18:53 |
| S29 | Recap: Back to Our Outcomes | 98 | 42 | 19:35 |
| S30 | Sources | 83 | 36 | 20:11 |
| **Total** | 30 slides | **2,825** | **1,211** | **20:11** |

Viewer questions with expected answers: Q1 S05, Q2 S11, Q3 S15, Q4 S17, Q5 S20, Q6 S26, Q7 S27 (7 total).
Interview traps spoken or on slide: cleanup is optional (S10, S14), T1059.001 is not a tactic (S11), atomic vs emulation are not rivals (S16), atomics do not replace a pentest (S17), logs are not detection (S18), "probably a red team test" is not a verdict (S19), one passing test is not coverage (S20), disabling EDR to make a test work (S15, S26).

---

## S01 — Atomic Red Team Foundations
Welcome to The Blue Team Files. This is Episode 1 of our Atomic Red Team series for SOC analysts. Here is today's big question. Your team says, "We have a detection for that." How do you know? Today you meet the tool that lets you check, safely. One rule first: in this episode we run nothing. We read, we think, and we plan.

## S02 — What We Are Going to Learn
[POINT TO] the six steps. By the end, you will be able to do six things. One, explain what Atomic Red Team is. Two, read an atomic test file, field by field. Three, map a test to MITRE ATT&CK. Four, tell atomic testing apart from emulation and from a pentest, and tell visibility from detection and prevention. Five, use atomics in a SOC: the purple loop, thresholds, hunts and triage. Six, complete a safe, read-only lab.

[TRANSITION] Let's start with a story.

## S03 — The Alert That Never Fired
Detection validation means proving, with a safe and controlled test, that a detection rule really fires on the behaviour it claims to catch. A rule that exists is not the same as a rule that works. Validation replaces belief with evidence, and evidence is what you show your team lead.

[POINT TO] the timeline. Example one, and it is synthetic. At ten o'clock, written approval covers one lab host, LAB-WIN-01. The team reads one PowerShell test and runs it at 10:12. In the SIEM, the process event is there. The alert is not. Verdict: visible, but not detected. Nobody knew until someone tested.

## S04 — Rules of Engagement Before Any Test
Rules of engagement are the written limits for any test: who approved it, which hosts are in scope, what time window applies, and how every change will be undone. Atomic tests run real attacker techniques, so treat each one like a live change, with a ticket, an owner and a rollback plan.

Five rules. Written authorization from the environment owner, and never production without it. A lab host that mirrors your real build, security tools on. Read the YAML first. Snapshot before, clean up after, because some tests have no cleanup. Record every result, even a blocked one. Tests can leave a system in an undesirable state.

[TRANSITION]

## S05 — Atomic Red Team at a Glance
Atomic Red Team is an open-source library of small, focused security tests, created by the security company Red Canary. Each test maps to a MITRE ATT&CK technique, which is a known attacker method. Tests use a structured format, so people can read them and automation frameworks can run them.

[POINT TO] the cards. Simple, structured, mapped. Its stated purpose: validate visibility, test detection coverage, and emulate adversary behaviours. [ASK THE ROOM] Question one: is Atomic Red Team a hacking toolkit? [PAUSE] Expected answer: no. It is a test library for defenders, used only in authorized labs.

## S06 — What Is an Atomic Test?
An atomic test is one small, documented action that reproduces a single variation of an attacker technique. It has a name, a unique ID, the platforms it supports, the command to run, and sometimes a cleanup step. Think of it simply as one brick, not the whole house.

[POINT TO] the chain. Technique, T1059.001 PowerShell. One variation, such as an encoded command. The atomic test that performs it. Then the evidence your logs and alerts should show. Atomic means small and isolated. It never means complete.

## S07 — Where Tests Live: The atomics/ Folder
The atomics directory is the folder in the Atomic Red Team repository that holds every test. Inside it there is one subfolder for each MITRE ATT&CK technique ID. So if you know the technique ID, you already know exactly where to look for its tests and its documentation.

Example two. [POINT TO] T1059.001. A YAML file, the machine-readable definition. A Markdown file, the human-readable version. Optional src and bin folders, only when a test needs extra files. Never assume those files are safe. Read them.

## S08 — Anatomy of One Test: The YAML
YAML is a plain-text format made of indented key and value pairs. Every atomic test file uses YAML to describe its tests in a structure that both humans and machines can read. If you can read indentation and colons, you can read an atomic test. No programming needed.

Example three, written for this lesson, not copied from the repository. At the top, attack_technique and display_name. Then a list called atomic_tests. Our test writes a harmless marker file. [POINT TO] hash, curly brackets, output_file. That is replaced at run time with the default path, so read the default first.

## S09 — Deep-Dive: Field by Field (1 of 2)
A field is one named key inside the YAML, such as name, platform or executor. Each field answers one question about the test. Read the fields in order and you know what the test does, where it runs, and how to prove it ran, before anything touches a system.

[POINT TO] the last column. attack_technique must match the folder, or results are mis-mapped. Use display_name in reports. Cite auto_generated_guid in evidence, because test numbers can shift. supported_platforms saves wasted runs. And a thin description means read the command extra carefully.

## S10 — Deep-Dive: Field by Field (2 of 2)
Input arguments are named variables that a test uses. Inside the command they appear as a name wrapped in a hash sign and curly brackets. At run time each one is replaced with its default value, or with a value that you choose for your own lab setup.

Example four: output_file becomes a marker file in the C Temp folder. Dependencies check prerequisites, and get_prereq_command may download files, so check the source. The executor gives the interpreter, elevation and command. Interview trap: cleanup_command is optional. Some tests have none, so plan your own undo or snapshot revert.

[TRANSITION]

## S11 — Mapping to MITRE ATT&CK
MITRE ATT&CK is a free, public knowledge base of real attacker behaviour. It groups behaviour into tactics, which are the attacker's goals, and techniques, which are the methods used to reach them. Every tactic and technique has a stable ID, so teams everywhere describe behaviour the same way.

Example five. [POINT TO] the chain. Tactic TA0002, Execution: the why. Technique T1059, Command and Scripting Interpreter: the how. Sub-technique T1059.001, PowerShell. [ASK THE ROOM] Question two: is T1059.001 a tactic? [PAUSE] Expected answer: no. It is a sub-technique serving the Execution tactic.

## S12 — Series Preview: Techniques We Will Meet
A technique ID is ATT&CK's stable label for one attacker method, like T1059.001. Using IDs means a red teamer, a detection engineer and an analyst on any team all mean exactly the same behaviour. IDs remove the confusion caused by nicknames, tool names and different vendor alert titles.

Names only today. PowerShell and Rundll32 come in Episode 3. Run keys, Scheduled Task and LSASS Memory come in Episode 4. LSASS Memory is credential access, so it gets the highest caution, lab only. Notice that one technique can serve more than one tactic.

## S13 — Executors and Platforms
An executor is the program that runs a test's command. It might be PowerShell, Command Prompt, bash or sh. The manual executor means a person follows written steps instead. The executor tells you which process should appear in your logs and your SIEM when the test finally runs.

Example six. PowerShell on LAB-WIN-01 should show PowerShell process events, and script-block logs if enabled. Command Prompt shows cmd.exe. bash on LAB-LNX-01 shows shell processes. Manual tests need exact operator times. And elevation_required true means admin rights: review harder.

## S14 — Read Before You Run
A pre-run review is a short, written check of a test before anyone executes it. You look at the command, the prerequisites, the privileges it needs, and whether cleanup exists. It takes about five minutes, and it prevents most lab accidents and most confusing test results later on.

Five questions: what does each line do, what prereqs or downloads, admin rights or not, is there cleanup, and what evidence should appear? Example seven: a test with no cleanup command. Don't skip it. Revert the LAB-WIN-01 snapshot afterwards, and write that in the record.

[TRANSITION]

## S15 — Scenario: Purple Lab Morning on LAB-WIN-01
A scenario is a realistic, step-by-step story of events with times attached. We use scenarios to practise reaching a verdict from evidence, not from guesses. Every scenario in this series is synthetic: made-up hosts, made-up addresses and made-up times, built only for training, never taken from real incidents.

Example eight. [POINT TO] the timeline. A change ticket covers LAB-WIN-01 from 09:45 to 11:00. Test A runs; events arrive within three minutes, but no alert. Test B runs; the EDR blocks it and alerts. A's cleanup is verified; B had none, so the snapshot is reverted. [ASK THE ROOM] Question three: what is the verdict for Test A? [PAUSE] Expected answer: visible, not detected: a gap. B is prevented and alerted. A blocked test is a result. Record it. Never switch off the EDR to make it work.

## S16 — Atomic Tests vs Adversary Emulation
Adversary emulation means chaining many techniques into one realistic operation that imitates how a specific attacker behaves from start to finish. Instead of one small test, you run a whole connected story, such as access, discovery and persistence, in order, the way a real threat group might.

Atomic Red Team is a library; its unit is one technique variation. MITRE Caldera is a platform: server, agents, adversary profiles, abilities and planners that chain techniques into operations. Interview trap: they are not rivals. Many teams check single detections with atomics, then whole chains with emulation.

## S17 — Atomic Test vs Penetration Test
A penetration test is an authorized attempt to find and exploit weaknesses in a system or network. It answers one question: could an attacker get in, and how far could they go? It is usually goal-driven and creative, and it ends with a detailed written report of findings.

[POINT TO] left, then right. An atomic test asks: will we see and detect this behaviour? A pentest asks: can someone break in? [ASK THE ROOM] Question four: your manager says, we ran atomics, so we can skip the pentest. Right or wrong? [PAUSE] Expected answer: wrong. They answer different questions.

## S18 — Visibility vs Detection vs Prevention
Visibility means the event was logged. Detection means a rule turned that event into an alert. Prevention means a control stopped the action. These are three genuinely different outcomes, and a single test can give you one of them, two, all three, or none of them at all.

[POINT TO] each row. Missing visibility? Fix the log source first. Missing detection? Write or tune the rule. Prevented? Still confirm an alert fired, because a silent block teaches the SOC nothing. None at all is a blind spot. Interview trap: we have logs for it is visibility, not detection.

[TRANSITION]

## S19 — Normal Test Activity vs Abnormal Activity
A benign look-alike is legitimate activity that looks like an attack on the surface. For example, a software deployment agent may run encoded PowerShell every night. It looks suspicious, but it is approved, signed and expected. Telling these apart quickly is a core skill for every SOC analyst.

Example nine. [POINT TO] one row at a time. The approved test: lab host, ticket, inside the window, stops after cleanup. A possible attack: production host like FIN-WS-07, no ticket, off-hours, more techniques follow. The look-alike: signed parent, fixed schedule. It's probably a red team test is never a verdict. Confirm or escalate.

## S20 — One Test Is Not Coverage
Detection coverage is how much of a technique's realistic variations your controls can actually see and alert on. It is never proven by one passing test. Coverage is a measured claim, so it needs numbers: how many variations you tested, and how many of them raised an alert.

Example ten, illustrative. Three PowerShell variations on LAB-WIN-01. Encoded command: alert. Script from a file: visible, no alert. Different flags: no alert. [ASK THE ROOM] Question five: what do you write in the report? [PAUSE] Expected answer: one of three variations detected, with the test GUIDs. Never T1059.001 covered.

## S21 — Telemetry-First Thinking
Telemetry-first thinking means writing down which logs and which fields should show a test before you run it. Then you compare that prediction with what really arrived in the SIEM. The gap between what you predicted and what you actually see is exactly where your real detection engineering work begins.

[POINT TO] the five steps. Predict the source, event and fields. Confirm the host is sending that source now. Run in the authorized window, from Episode 2. Compare: visible, detected, prevented or missing. Explain each gap. If visibility fails, stop. No rule can fire on data that never arrives.

## S22 — The Purple Team Loop
Purple teaming means red and blue teams working together openly. Red runs a documented test and shares what ran and when. Blue checks the telemetry, the alerts and the triage. Then both sides tune and retest. Nobody is trying to win; everyone is trying to improve the organisation's detection.

[POINT TO] the loop. Red runs and shares the GUID and time. Blue checks telemetry, alert and triage. Both tune. Both retest the same test on the same host, then add a new variation. The loop is only finished when a retest proves the fix.

[TRANSITION]

## S23 — Validation Thresholds (RECOMMENDED)
A threshold is a limit that turns a measurement into a decision, for example how long an alert may take before we call it missed. The values on this slide are my recommended starting points as a detection engineer, not vendor-official numbers. Always tune them to your own environment.

Telemetry within five minutes, because lag hurts real investigations too. High-severity alerts within five more. Wait thirty minutes before calling a test missed. At least three variations before claiming partial coverage. Retest after every rule change, and quarterly. And zero uncleaned hosts, because leftovers pollute later tests.

## S24 — Hunts: Find the Test, Check the Rule
A hunt is a search an analyst writes to look for evidence proactively, instead of waiting for an existing rule to raise an alert. In detection validation, hunts confirm that test events really arrived in the SIEM, and they show which fields a better rule could use later.

Hunt one is QRadar AQL, kept generic. Process Name and Command Line are custom properties, and names vary by log source, so map them to yours. It finds encoded PowerShell from 10.20.30.41. Hunt two is Sigma-style. Tune by allowlisting signed parent processes, never by the word PowerShell alone.

## S25 — Triage Playbook: Atomic-Looking Alert
A triage playbook is an ordered list of checks an analyst follows to classify an alert. It decides three things: is this real, does it need escalation, and does it need containment. Using the same order every time keeps your verdicts consistent between different analysts and night shifts.

One, approved ticket for this host and time? Two, lab-tagged host? Three, command line and GUID match? Four, all match means test evidence; any mismatch, treat it as real. Five, production host or unknown operator: escalate to L2 and isolate per playbook. Six, record the outcome. Attackers read the same public tests.

[TRANSITION]

## S26 — SOC Heads-Up: What Matters Most
A heads-up is a short warning about the mistakes that most often lead to wrong verdicts, unsafe tests, or coverage claims bigger than the real evidence. These are also the points interviewers love to test, so practise saying them out loud until they feel completely natural to you.

Authorization first. Read first. Blocked is data: record it, and do not disable controls casually. Report variations, not techniques. Real attackers can look test-like. [ASK THE ROOM] Question six: the EDR blocks your test. Disable it and rerun? [PAUSE] Expected answer: no. Record the block and confirm an alert fired.

## S27 — Lab: Read-Only YAML Exercise
A read-only lab means you study files and write findings without executing any command. Nothing on any system changes. It is the safest possible way to learn the format, and it builds the habit of reading a test completely before you ever run one in a real lab.

Open the public GitHub page for the T1059.001 YAML file in your browser. Five tasks: technique and name; name, GUID, platforms and executor for the first three tests; inputs, defaults and elevation; cleanup and dependencies, yes or no; and one predicted log event for test one. [ASK THE ROOM] Question seven: why no execution yet? [PAUSE] Expected answer: we have no isolated, authorized lab until Episode 2.

## S28 — Quick Quiz
Quiz time. Pause the video after each question and answer out loud. [PAUSE] Question one: which field tells you a test needs admin rights? Answer: elevation_required. True means admin rights. Question two: is T1059.001 a tactic, technique or sub-technique? Answer: a sub-technique of T1059, Command and Scripting Interpreter, serving the Execution tactic, TA0002. Question three: the EDR blocks your atomic. Pass, fail or result? Answer: a result. Record it as prevented, confirm an alert was raised, and clean up or revert. Question four: one test alerts. Is T1059.001 covered? Answer: no. Report one variation detected, then test more variations. We recommend at least three before even saying partial coverage.

## S29 — Recap: Back to Our Outcomes
Let's tick our six outcomes. Atomic Red Team is Red Canary's open-source library of small tests mapped to ATT&CK. You can read the YAML: technique, tests, GUID, platforms, inputs, dependencies, executor, and cleanup when present. Tactic is the why, technique is the how. Atomic is not emulation, and not a pentest. Visibility is not detection, and detection is not prevention. And in the SOC: purple loop, recommended thresholds, hunts and triage, always in an authorized lab. Your homework: finish the five read-only lab tasks and write your answers in a notebook. We use them in the next episode.

## S30 — Sources
Everything today comes from primary sources: the Atomic Red Team docs and FAQ at atomicredteam dot io, the Red Canary GitHub repository, MITRE ATT&CK, MITRE Caldera, IBM's QRadar AQL documentation, and the Sigma project. Test lists change often, so always check the live repository, never an old screenshot. Next time, in Episode 2, we build a safe lab with snapshots, install Invoke-AtomicRedTeam, and walk the full cycle: show details, check prereqs, run one test, and clean up. Bring your homework. See you there.
