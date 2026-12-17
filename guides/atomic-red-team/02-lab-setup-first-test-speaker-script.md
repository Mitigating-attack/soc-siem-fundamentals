# Ep2 — Lab Setup and Your First Atomic Test · Full Speaker Script
The Blue Team Files | Atomic Red Team | Detection Validation — SOC Series · Episode 2 of 6 · Matches ep2-deck-content.md S01–S30 exactly
Voice: world-class trainer + SOC/SIEM expert, simple speakable English for freshers. Pace: 140 words per minute.
Narration words (spoken text only, stage cues excluded): 2,962 → 21:09 spoken at 140 wpm. Allow about 30 extra seconds for [PAUSE] beats; the final video runs about 21 minutes.
Spoken definitions: every section except S01, S02, S28, S29, S30 opens with a 48–55 word definition (first paragraph), then the example.
Stage cues: [POINT TO] [ASK THE ROOM] [PAUSE] [DEMO] [TRANSITION]. In the video, [ASK THE ROOM] means asking the viewer directly and holding a short beat before the answer. [DEMO] means screen capture from the isolated lab, synthetic hostnames only.
Synthetic data: LAB-WIN-01 (10.20.30.41), LAB-LNX-01 (10.20.30.42), ticket CHG-LAB-0507, snapshot pre-ART-0507, GUID 7c3e9a14-2b6d-4f80-9d1e-5a8c0f3b6e27, PID 6120, times and .example addresses are all made up for training. Everything runs only in an authorized, isolated lab.

## Timing table

| Slide | Title | Words | Seconds | Cumulative |
|---|---|---|---|---|
| S01 | Lab Setup and Your First Atomic Test | 58 | 25 | 0:25 |
| S02 | What We Are Going to Learn | 82 | 35 | 1:00 |
| S03 | The Trainee Who Typed "All" | 116 | 50 | 1:50 |
| S04 | Written Authorization: The Test Request | 99 | 42 | 2:32 |
| S05 | Overview: The Lab Map | 102 | 44 | 3:16 |
| S06 | Lab Isolation Design | 100 | 43 | 3:59 |
| S07 | Installing Invoke-AtomicRedTeam | 108 | 46 | 4:45 |
| S08 | Read the YAML Before You Run | 103 | 44 | 5:29 |
| S09 | Inspect with -ShowDetailsBrief and -ShowDetails | 95 | 41 | 6:10 |
| S10 | CheckPrereqs, Then GetPrereqs | 110 | 47 | 6:57 |
| S11 | Select One Test: Number, Name or GUID | 102 | 44 | 7:41 |
| S12 | Run It: Inputs, Timeout, Interactive | 102 | 44 | 8:25 |
| S13 | Deep-Dive: The Execution Log, Field by Field | 106 | 45 | 9:10 |
| S14 | Cleanup vs Snapshot Revert | 96 | 41 | 9:51 |
| S15 | The Results Register | 100 | 43 | 10:34 |
| S16 | Examples: Blocked and No Cleanup | 115 | 49 | 11:23 |
| S17 | Scenario: First Discovery Test, End to End | 113 | 48 | 12:11 |
| S18 | CheckPrereqs vs GetPrereqs | 92 | 39 | 12:50 |
| S19 | Local Run vs -Session Remote Run | 96 | 41 | 13:31 |
| S20 | Install Script vs PowerShell Gallery | 98 | 42 | 14:13 |
| S21 | Normal vs Abnormal Discovery Activity | 93 | 40 | 14:53 |
| S22 | Deep: Confirm the Pipeline Before "Missed" | 110 | 47 | 15:40 |
| S23 | Validation Thresholds (RECOMMENDED) | 107 | 46 | 16:26 |
| S24 | Hunts: Find the First Discovery Test | 102 | 44 | 17:10 |
| S25 | Triage Playbook: "Is This Our Test?" | 108 | 46 | 17:56 |
| S26 | SOC Heads-Up: What Matters Most | 94 | 40 | 18:36 |
| S27 | Lab: Build, Install, Run One, Clean, Record | 102 | 44 | 19:20 |
| S28 | Quick Quiz | 101 | 43 | 20:03 |
| S29 | Recap: Back to Our Outcomes | 88 | 38 | 20:41 |
| S30 | Sources | 64 | 27 | 21:08 |
| **Total** | 30 slides | **2,962** | **1,268** | **21:08** |

Viewer questions with expected answers: Q1 S10, Q2 S11, Q3 S16, Q4 S17, Q5 S22, Q6 S26 (6 total).
Interview traps spoken or on slide: Invoke-AtomicTest All as a first run (S03, S11, S28), CheckPrereqs installs nothing; only GetPrereqs fetches (S10, S18), test numbers are not stable references; cite the GUID (S11), disabling EDR to make a test work (S16), no SIEM event is not yet a detection miss (S22), "probably the red team" is never a verdict (S25), timeout force-terminates the process and its children (S12) (7 total).
Homework: S27 five-task lab. Episode 3 teaser: S30.

---

## S01 — Lab Setup and Your First Atomic Test
Welcome back to The Blue Team Files. This is Episode 2 of our Atomic Red Team series for SOC analysts. In Episode 1 we only read. Today you press Enter for the first time. So let's make sure it is the right Enter, on the right machine, with the right paperwork, and that we can undo it afterwards.

## S02 — What We Are Going to Learn
[POINT TO] the six steps. By the end, you will be able to do six things. One, write a test request and build an isolated lab. Two, install the module and the atomics folder. Three, inspect a test before it runs. Four, run exactly one test, selected by its GUID. Five, read the execution log, clean up and record the result. Six, use all of this in a SOC: normal versus abnormal, thresholds, hunts and triage.

[TRANSITION] First, a story about what not to do.

## S03 — The Trainee Who Typed "All"
A first run is the first time a tester executes an atomic test in a lab. It matters more than it sounds, because the habits you build on day one, like reading first, choosing one test, and writing things down, are the habits you will repeat on every later test.

Example one, synthetic. [POINT TO] the timeline. A trainee installs the module on LAB-WIN-01 with no ticket, then types Invoke-AtomicTest All. By 13:40 the host is full of leftovers and alerts. [PAUSE] At 14:10, nobody can say which test caused which alert. No GUIDs, no times, no register. Half a day, zero evidence. Interview trap: running All is not a smart first move. The official docs advise against it.

## S04 — Written Authorization: The Test Request
Written authorization is a signed and dated approval from the person who owns the environment. It states exactly what may be tested, on which hosts, in which time window, and by whom. Without it, even a harmless test on a lab machine is unauthorized activity, and you are the one exposed.

Example two is our synthetic request, CHG-LAB-0507. [POINT TO] each row. Scope: one discovery test, T1082, chosen by GUID. Hosts: LAB-WIN-01 only. Window: ninety minutes on the sixteenth of December. Owner: the person who can say yes or stop. Rollback: cleanup, then a named snapshot. Contact: the SOC shift lead.

## S05 — Overview: The Lab Map
A test lab is a set of disposable machines, built like your real endpoints, where attacker techniques can run without touching production. Disposable means you can throw a machine away and rebuild it in minutes. Built like your endpoints means the same operating system, agents and settings that your real users have.

[POINT TO] the map. Operator PowerShell runs on LAB-WIN-01, our Windows target at 10.20.30.41, with EDR, Sysmon and audit policy on. LAB-LNX-01, at 10.20.30.42, is the Linux target with PowerShell Core. Both send logs to the lab SIEM. Everything sits on a host-only network with no route out and no domain trust.

## S06 — Lab Isolation Design
Lab isolation means the test machines are cut off from real systems, so mistakes, downloaded payloads and changed settings cannot spread beyond them. Isolation is a design decision you make before installing anything. It is far easier to build a closed lab than to clean up after a test escaped into a real network.

Five controls. A host-only network. No domain trust. A snapshot before every run, named after the ticket. EDR and log agents installed, checking in and active. The official docs ask for exactly that. And internet access only when a reviewed prerequisite needs it, then off again.

[TRANSITION]

## S07 — Installing Invoke-AtomicRedTeam
Invoke-AtomicRedTeam is a PowerShell module from Red Canary. A module is a package of commands you load into PowerShell. This one reads the atomic test YAML files and gives you commands to inspect, check, run and clean up tests, so you never copy and paste commands from a web page.

[POINT TO] Route A. The official install script is downloaded and run in memory, then Install-AtomicRedTeam with getAtomics also fetches the atomics folder. Options include Force, noPayloads and InstallPath. Route B uses the PowerShell Gallery, with powershell-yaml alongside. On Linux and macOS you need PowerShell Core. Import the module, then set the atomics folder path once. Read the script first.

## S08 — Read the YAML Before You Run
A pre-run review is a short, written check of a test's command, prerequisites, privileges and cleanup before anyone executes it. You met these five questions in Episode 1 as a reading exercise. Now the module is installed, so the review happens on the real files in your atomics folder, every single time.

What runs, and with which executor? Which input defaults get substituted? What does the get-prereq command download, and from where? Is elevation required? And is cleanup_command present? Remember from Episode 1: it sits under the executor, and some tests have none. One test is one variation, so review each one separately.

## S09 — Inspect with -ShowDetailsBrief and -ShowDetails
ShowDetails prints the full definition of a test without running anything: description, platforms, inputs, executor, command, cleanup and prerequisites. ShowDetailsBrief prints only a short list of the tests available for a technique. Use the brief list to find candidates, then the full view to review one test properly before any decision.

Example three. Our first technique is T1082, System Information Discovery, under the Discovery tactic, TA0007. [DEMO] Brief list first. Then ShowDetails on one test. Copy its GUID into your register. Ours is synthetic. Never trust a test number from a blog; read your own copy.

## S10 — CheckPrereqs, Then GetPrereqs
Prerequisites are the files, tools or settings a test needs before it can work. They are listed under dependencies in the YAML. Each one has a check command that asks whether the prerequisite exists, and a get command that fetches or installs it. Knowing which is which keeps your lab safe.

Step one, CheckPrereqs reports met or not met. Step two, read the get command: which URL, which package? Step three, GetPrereqs, only inside your window. [ASK THE ROOM] Question one: which switch can download files? [PAUSE] Expected answer: GetPrereqs. CheckPrereqs only checks. Example four: someone skipped this, the tool was missing, and the run did nothing. That is a no-op, not a pass.

## S11 — Select One Test: Number, Name or GUID
A test GUID is a globally unique identifier: a long string of letters and numbers given to one atomic test. Test numbers are just positions in a list, and they can shift when tests are added or removed. The GUID stays with the same test, so it is the reference you record.

Three ways to pick one test. By number. By exact name. Or by GUID, which is example five. [ASK THE ROOM] Question two: why record the GUID and not the number? [PAUSE] Expected answer: numbers can shift between versions; the GUID points to the same test. And the fourth card: never start with All.

## S12 — Run It: Inputs, Timeout, Interactive
Run controls are the Invoke-AtomicTest parameters that change how a single test runs. Input arguments replace default values. A timeout limits how long the test may run. Interactive mode lets a command ask you questions. An execution log path tells the module exactly where to write its record of the run.

[DEMO] Check prereqs by GUID, then run by GUID. TimeoutSeconds defaults to 120; when time runs out, the process and its children are force-terminated. InputArgs takes a hashtable, and each key must exist in the test's input arguments. If a command waits for you, add Interactive, but then output cannot be redirected.

## S13 — Deep-Dive: The Execution Log, Field by Field
The execution log is a record the module writes for each test it runs, in a comma-separated, CSV-style format. One row answers five questions: when it ran, what ran, where it ran, who ran it, and how it ended. It is your strongest proof when someone asks about the test.

Example six. [POINT TO] each row. Time: inside the window, or stop. Technique and test: match the ticket. Host: lab only. Username: a named operator. GUID: the join key to SIEM and ticket. PID: finds the same run in Sysmon or event 4688. Exit code zero: ended normally. Set the log path yourself and check the file exists.

## S14 — Cleanup vs Snapshot Revert
Cleanup is the test's own undo step, written in its cleanup command and run with the Cleanup switch. A snapshot revert is different: it rolls the whole virtual machine back to a saved moment. Cleanup is precise but sometimes missing. A revert is complete, but it also erases everything since that moment.

[POINT TO] the left side. Cleanup undoes only the selected test, and you still verify: files, registry keys, services. [POINT TO] the right side. A revert wipes everything, including your local execution log. So the order is: export evidence, run cleanup, verify, then revert if anything is left.

## S15 — The Results Register
A results register is a simple table where you record every test run: which test, by GUID, on which host, at what time, with what outcome, with a link to the evidence, and whether cleanup was done. It turns a pile of lab activity into proof that others can check.

[POINT TO] the Rule column. GUID always. Host matches the ticket. Start and end time from the log. Outcome uses four words: visible, detected, prevented, missed. Evidence is a link, never "I saw it". Cleanup is done, absent and reverted, or failed. We reuse this register in every episode until the capstone.

## S16 — Examples: Blocked and No Cleanup
A test outcome is what actually happened when the test ran. It can be visible, detected, prevented or missed, or the test may not have run at all. Every outcome is useful information. The only useless result is one that nobody wrote down, or one that was quietly forced to pass.

Example seven. GetPrereqs downloads a tool, and the EDR quarantines it and raises an alert. [ASK THE ROOM] Question three: pass, fail, or result? [PAUSE] Expected answer: a result. Record prevented and alerted. Interview trap: do not switch off the EDR to make it work; that needs a documented exception. Example eight: ShowDetails shows no cleanup command. Document a manual undo, revert the snapshot, and record absent, reverted.

## S17 — Scenario: First Discovery Test, End to End
A scenario is a realistic, step-by-step story of events with times, used to practise reaching a verdict based on evidence. Here the scenario is our own first discovery test, from preparation to cleanup. Follow the times, and notice that every claim at the end points back to a log or record.

Example nine. 09:20, snapshot taken, agents checking in, SIEM heartbeat seen. 09:35, ShowDetails read, prereqs met, GUID copied. 09:40, run by GUID, exit code zero, PID 6120. 09:44, the SIEM shows systeminfo, parent PowerShell, same PID. No alert. [ASK THE ROOM] Question four: should one systeminfo run raise an alert? [PAUSE] Expected answer: usually not; admins run it daily. 09:58, cleanup verified. Verdict: visible, not detected.

[TRANSITION]

## S18 — CheckPrereqs vs GetPrereqs
CheckPrereqs asks one question: is everything this test needs already here? GetPrereqs acts on the answer: it goes and gets whatever is missing, which means downloading files or installing software on the host. The first only looks. The second changes the machine, so it needs the same review as the test.

[POINT TO] the Changes host row. CheckPrereqs is designed not to change anything. GetPrereqs downloads or installs, often from the internet, so verify the source. Run CheckPrereqs first, every time. Interview trap: "I ran CheckPrereqs, so everything got installed." Wrong. Only GetPrereqs fetches.

## S19 — Local Run vs -Session Remote Run
A local run executes the test on the same machine where you are typing. A remote run uses the Session parameter to send the test through PowerShell Remoting, which is PowerShell's built-in way to run commands on another computer. Same test, but the place it executes, and the evidence, both change.

Locally, the test runs on LAB-WIN-01, and the parent is your own PowerShell window. With Session, it runs on LAB-LNX-01, and the target shows a remoting process instead. Remote runs also widen scope: the ticket must list every target, and remoting itself must be approved.

## S20 — Install Script vs PowerShell Gallery
An install route is the way the module and the atomic tests reach your lab host. Both routes in the official docs work. They differ in how you check what you are trusting, which options you get, and whether the atomics folder comes in the same step or a separate one.

The install script needs reading before you run it, and it brings the atomics with getAtomics. The Gallery route installs invoke-atomicredteam and powershell-yaml, then the atomics folder is a separate step in the docs. Pick one route per lab, and never install either on your daily workstation.

## S21 — Normal vs Abnormal Discovery Activity
A benign look-alike is legitimate activity that resembles an attack on the surface. Discovery commands are the classic case. Systeminfo, whoami and tasklist are everyday admin tools, and attackers use them too. So the command alone never decides the verdict. The host, the paperwork, the parent process and the pattern do.

Example ten. An admin runs systeminfo on a server during patching, under a maintenance ticket, from their console. One command, then patching. Benign. Compare a production host with no ticket, where an Office app spawns systeminfo, whoami and tasklist in a burst.

## S22 — Deep: Confirm the Pipeline Before "Missed"
The logging pipeline is every step between an event happening on a host and a parsed, searchable record in your SIEM. Audit policy creates the event, an agent forwards it, and the SIEM parses it into fields. If any link is broken, no rule can fire, however well it was written.

Five checks. Process creation auditing with command line, event 4688. Sysmon installed, Event ID 1 present locally. The agent checking in today. Fields parsed, not raw text only. And controls left on, with blocks recorded and exceptions only in writing. [ASK THE ROOM] Question five: no event in the SIEM, so the detection missed? [PAUSE] Expected answer: not yet. Prove the pipeline first.

## S23 — Validation Thresholds (RECOMMENDED)
A threshold is the limit that turns a measurement into a decision. For example, how many minutes you wait before calling a test missed. These values are recommended starting points from SIEM practice, not vendor rules. You tune them with your own ingestion data, and you label them recommended in every report.

Telemetry within five minutes, because lag hurts real cases too. Wait thirty minutes before saying missed. Alert on three or more distinct discovery tools by one user in ten minutes; one command is noise, a burst is a pattern. Keep the 120 second timeout for discovery. Snapshot no older than an hour. Zero unverified cleanups.

## S24 — Hunts: Find the First Discovery Test
A hunt is a search an analyst writes and runs on purpose, looking for evidence instead of waiting for a rule to fire. Here we hunt for our own first test. That proves two things at once: the data arrived, and we know exactly what a future rule must match.

Caveat first: QRadar property names like Process Name depend on your log source parsing and custom properties, so check yours. Hunt one looks for systeminfo, whoami or tasklist on 10.20.30.41 in the last two hours. Hunt two, Sigma-style, matches those tools spawned by PowerShell. Allowlist admin consoles by parent path and signer.

## S25 — Triage Playbook: "Is This Our Test?"
A triage playbook is an ordered list of checks an analyst follows to classify an alert and decide what happens next: close, escalate or contain. The order matters. Each step is quick, and the playbook stops you from closing a real attack just because it looks like a familiar test.

Is there an approved ticket for this host and time? Is the host lab-tagged? Do the execution log time, user, PID and GUID match the event? If everything matches, it is test evidence. One mismatch, and you treat it as real: escalate to L2 and isolate per playbook. Interview trap: "probably the red team" is never a verdict.

## S26 — SOC Heads-Up: What Matters Most
A heads-up is a short warning about the mistakes that most often cause unsafe tests, wrong verdicts or overstated results. These five are the ones I see most in new analysts and in interviews. If you remember only one slide from today, make it this one, and say it out loud.

Paper first. One test, by GUID. CheckPrereqs reads, GetPrereqs changes. Controls stay on. Pipeline before missed. [ASK THE ROOM] Question six: you just built a new lab. What is your first Invoke-AtomicTest command? [PAUSE] Expected answer: a ShowDetailsBrief or ShowDetails on one technique. Inspect before anything runs.

## S27 — Lab: Build, Install, Run One, Clean, Record
A hands-on lab is a guided exercise where you build and run something yourself, step by step, in an isolated environment. Watching is not the same as doing. The first time your own register row is filled in from your own log, the whole workflow will finally make sense to you.

Homework, in your own authorized lab: the five tasks on screen. Build and snapshot. Install and write your request. Read one T1082 test in full. Check prereqs, run it once by GUID, check your SIEM. Clean up, verify, and fill one register row. If CheckPrereqs says not met, stop and review.

## S28 — Quick Quiz
Five questions. Pause the video and answer each one, then listen. [PAUSE]

Question one: which switch can download files? Answer: GetPrereqs. CheckPrereqs only checks.

Question two: why the GUID? Answer: test numbers can shift; the GUID always points to the same test.

Question three: no SIEM event, so missed? Answer: not yet. Check audit policy, Sysmon, forwarding and parsing first.

Question four: no cleanup command? Answer: document a manual undo, export evidence, revert the snapshot, record absent, reverted.

Question five: is All a good first run? Answer: no. The official docs advise against it. Run one test at a time, by GUID.

## S29 — Recap: Back to Our Outcomes
[POINT TO] each line. Let's check our six outcomes. You can write a test request and build an isolated lab with controls on. You can install the module by one official route, and inspect a test with ShowDetails and CheckPrereqs. You can run exactly one test by GUID, with a log path and a timeout. You can read the execution log, clean up, verify and fill a register row. And you can use it in the SOC: pipeline first, look-alikes, recommended thresholds, hunts, and the question, is this our test?

## S30 — Sources
Everything today comes from primary sources. The Invoke-AtomicRedTeam documentation on atomicredteam.io, the Red Canary GitHub repositories, and MITRE ATT&CK for TA0007, T1082, T1057 and T1033. Tests, numbers and commands change, so always check the live docs.

[TRANSITION] Next time, in Episode 3, we run execution and defense evasion tests: PowerShell, T1059.001, and Rundll32, T1218.011, and we check exactly which telemetry should appear. See you there.
