# Advanced SOC L3 Interview Guide: 24 Questions with Worked Examples, Follow-up Traps and Checklists

The Blue Team Files | SOC Interview Series · L3

---

## Who This Guide Is For

This guide is for **L3 and senior SOC candidates**: senior analysts, threat hunters, detection engineers and incident response (IR) lead candidates. It assumes you already know L1-L2 basics such as alert triage, common Windows Event IDs, the CIA triad and phishing analysis. It does not repeat them.

At L3 the panel is not checking whether you know a definition. It is checking whether you can **make a decision with incomplete data, defend it with evidence, name what it costs, and show how you would measure the result.**

It covers **24 questions in 5 sections**:

1. Threat Hunting (Q1-Q6)
2. Detection Engineering (Q7-Q12)
3. Incident Response Leadership (Q13-Q17)
4. SOC Metrics & Quality (Q18-Q20)
5. SOC Architecture (Q21-Q24)

## How to Use This Guide (3 Passes)

1. **Pass 1 - Decide first.** Read only the bold question. Say your decision out loud in one sentence before you read the answer. L3 panels reward a clear position.
2. **Pass 2 - Evidence and numbers.** Read the Answer and the Example. Practise retelling each Example in under 2 minutes, using its numbers, log fields and timeline. Then replace the numbers with a case from your own work.
3. **Pass 3 - Survive the follow-up.** Have a friend read the **Follow-up trap** to you without warning. Answer it, then compare. Tick the **L3 checklist** only when you can do each item without notes.

## Answer Framework for L3: Decide -> Evidence -> Trade-off -> Outcome

| Step | What you say | Worked mini-example (Q: "Would you isolate a domain controller during an active incident?") |
|---|---|---|
| **Decide** | Your position in one sentence. No "it depends" without saying what it depends on. | "Yes, I would restrict it now, but to other DCs only, not a full shutdown." |
| **Evidence** | The specific facts that drive the decision: event IDs, counts, times, fields. | "At 04:06 a new Domain Admins member was added (4728), and at 04:10 a non-DC host 10.20.12.42 used replication rights on DC-HQ-02 (4662)." |
| **Trade-off** | What the decision costs, and what you rejected and why. | "We accept a few minutes of slow logons at 3 sites. Full shutdown was rejected because it loses memory evidence and breaks authentication everywhere." |
| **Outcome** | How you will know it worked, and the trigger to change course. | "Success means zero further 4662 from non-DCs in 30 minutes. If one appears, we move to full isolation and start the recovery plan." |

> **Synthetic-data note:** Every IP (192.0.2.x, 198.51.100.x, 203.0.113.x and 10.20.x.x lab ranges), domain (*.example), host, user, ticket, count and timestamp in this guide is invented for training. Thresholds and numbers marked **RECOMMENDED** are starting points to tune against your own baseline. They are not vendor-official values. Any testing mentioned is for authorized labs or approved change windows only.

---

## Section 1: Threat Hunting

**Q1. How do you design a hypothesis-driven threat hunt from scratch?**

**Answer:** I start with a hypothesis that is specific, testable and tied to a known gap. A good hypothesis names a behaviour, a place and a data source. For example: "An attacker with a stolen VPN session is creating remote services to move from the VPN pool to servers, and our rules miss it because they only watch workstations." Before I promise anything, I check the data. Do we have service-install events (Windows 7045) and network logons (4624 type 3) from servers, with at least 30 days of retention? If not, the first finding is a visibility gap, and that is a valid output. Next I scope it: the time window, the asset set and what "done" means. Then I write the analytic, run it and use stacking, which means counting values and reviewing the rarest ones first. Every hit gets a verdict: benign-explained, suspicious-escalated or unknown-needs-data. Every hunt ends with three outputs: findings, a detection or tuning proposal, and a list of data gaps. The failure modes I avoid are vague hypotheses like "look for bad PowerShell", hunting in data nobody has checked, and hunts that never become a rule.

**Example:** Hunt H-2026-14, 30-day window, VPN pool 10.20.8.0/24, 160 servers. Query: 7045 service installs on servers where the source logon (4624 type 3) came from the VPN pool. Result: 412 installs. 397 matched patch change windows (CHG tickets). 12 came from the signed ExampleBackup agent. 3 remained: user a.rao from 10.20.8.57 installed services on FS-HQ-02, APP-HQ-07 and DB-HQ-03 within 4 minutes at 01:52, with no change ticket. Escalated as INC-L3-2041. Detection DET-118 was proposed from the stable shape.

**Why it matters / what the interviewer checks:** Whether you run hunts as a repeatable process with exit criteria and outputs, not as open-ended searching.

**Follow-up trap:** "Your hunt found nothing. Was it a waste?" Do not say "the environment is clean". Say the hypothesis was refuted **for the data window you validated**, then list what you proved you can see, the saved query, the benign baseline you documented, and any gaps you found.

**L3 checklist:**
- [ ] I can write a hypothesis that names behaviour, scope and data source
- [ ] I check data availability and retention before running anything
- [ ] I name the three hunt outputs: findings, detection proposal, data gaps

---

**Q2. How is a threat hunt different from a detection rule and from an intel-led IOC search?**

**Answer:** They answer different questions, produce different outputs and cost different amounts. A **detection** is a known pattern that runs all the time. It must be precise enough for L1 to act on, and it is measured by precision and time to detect. An **intel-led IOC search** (IOC means indicator of compromise: a hash, IP or domain) takes indicators from a threat report and searches back in time. It is fast and cheap, but brittle, because attackers change indicators in hours. It answers one narrow question: "Were we touched by this campaign's known infrastructure?" A **hunt** starts from a hypothesis about behaviour and assumes our detections already failed. It is analyst-driven and can tolerate noise, because a human reviews every result. The three feed each other: intel gives a technique, the hunt proves whether that behaviour exists here and what benign looks like, and detection engineering turns the stable part into a rule. A common senior-level mistake is counting IOC sweeps as hunts in metrics. That inflates hunt numbers and hides that no behaviour-based hunting happened. I label them separately: IOC sweeps are automated in SOAR, and hunts sit in a backlog with written hypotheses.

**Example:** A threat report names domain cdn-sync.example and IP 203.0.113.44. The IOC sweep over 90 days of DNS and proxy logs takes 6 minutes and returns 0 hits. The same report describes the technique: a scheduled task created by an Office child process. A 30-day hunt on that behaviour returns 2 hits on 2,400 endpoints. One is a benign add-in installer on WS-FIN-0031. One is unexplained on WS-HR-0077 and is escalated. Rule DET-131 is built from the behaviour and runs at 0.4 alerts per day after tuning.

**Why it matters / what the interviewer checks:** Whether you understand that indicators decay fast and behaviour lasts, and whether you report your team's capacity honestly.

**Follow-up trap:** "The IOC sweep was clean, so are we safe from this actor?" No. Zero IOC hits only means that exact infrastructure was not seen. The actor's behaviour must still be hunted, because the next wave will use new domains.

**L3 checklist:**
- [ ] I can state the question each activity answers, in one line each
- [ ] I explain how a hunt hands a stable shape to detection engineering
- [ ] I keep IOC sweeps and behaviour hunts as separate metric labels

---

**Q3. Walk me through a beaconing hunt that uses baselines.**

**Answer:** Beaconing is malware checking in with its command-and-control (C2) server on a regular schedule. I aggregate outbound connections per source-destination pair over a long window, such as 24 hours, then calculate the count, the mean interval and the coefficient of variation (CV). CV is the standard deviation divided by the mean; a low CV means very regular timing. I allow for jitter, because many C2 tools randomise the interval. Next I filter by prevalence: destinations contacted by very few internal hosts (RECOMMENDED: 3 or fewer) matter most. Updaters, antivirus and NTP beacon too, but they talk to many hosts. Then I add response-size consistency and rare user agents. I enrich the survivors with domain age, certificate details, the process that made the connection (Sysmon Event 3 or EDR network events) and whether a user was logged on. The trade-offs are about data: proxy logs lack the process, NAT hides the real host in firewall logs, and DNS shows names but not volume. Common failure modes are a window too short to catch a beacon every 4 hours, and allowlisting by domain name alone on shared cloud hosting. The output is a ranked list for analysts, not an alert.

**Example:** 24 hours of proxy data: 2.1 million connections across 38,400 source-destination pairs. Filters (RECOMMENDED starting values): count of 50 or more, CV of 0.15 or less, prevalence of 3 hosts or fewer. Result: 41 pairs. 37 were known SaaS updaters, confirmed by signer and path. 4 remained. Top hit: WS-ENG-0142 (10.20.12.42) to telemetry.update-check.example, 288 connections, one every 300 seconds plus or minus 12 (CV 0.04), each response 1,312 bytes. EDR showed rundll32.exe launched from the user's AppData folder. The domain was registered 9 days earlier. Escalated as INC-L3-2077.

**Why it matters / what the interviewer checks:** Whether you can turn statistics into a defensible shortlist and explain what each filter removes and what it might hide.

**Follow-up trap:** "What if the attacker uses heavy jitter, say 50 percent?" CV alone then fails. Say you would lengthen the window, look at connection counts per day and rare destinations, and pivot to the process and parent on the endpoint, because timing is only one signal.

**L3 checklist:**
- [ ] I can explain CV in one sentence and why jitter weakens it
- [ ] I filter by prevalence before I spend analyst time
- [ ] I always pivot from network to process before escalating

---

**Q4. How do you hunt for Kerberos abuse in Active Directory, including golden and silver ticket concepts?**

**Answer:** Identity is where most intrusions become domain-wide incidents, so I hunt Kerberos on every domain controller (DC), not one. Key events are 4768 (a ticket-granting ticket, or TGT, was requested), 4769 (a service ticket was requested) and 4771 (pre-authentication failed), plus 4624 and 4672 on member servers. **Kerberoasting** shape: one account requesting service tickets for many service accounts in minutes, especially with RC4 encryption (type 0x17) in a domain that should use AES. **AS-REP roasting** shape: tickets for accounts with pre-authentication disabled, so I also hunt that configuration directly. **Golden ticket** means a forged TGT. Detection concepts: service ticket use with no matching TGT issued by any DC, unusual ticket lifetimes, account names or IDs that do not exist, and RC4 where policy says AES. **Silver ticket** means a forged service ticket. Concept: a Kerberos logon on a target server with no matching 4769 on any DC, because no DC ever issued it. That needs server-side logs. The trade-off is volume, so I aggregate by account and time window. Suspected golden ticket means a planned krbtgt password reset, done twice with replication time between, not a panic reset.

**Example:** 7 days of 4769 from DC-HQ-01, DC-HQ-02 and DC-HQ-03: 1.9 million events. User m.iyer on WS-FIN-0213 (10.20.40.13) requested tickets for 46 distinct service names in 3 minutes on 2026-12-09 at 14:21. 44 of them used RC4 (0x17). Her 30-day baseline: 6 service names per day, all AES. Escalated. Service accounts with weak passwords were rotated to long random passwords, and RC4 was disabled where applications allowed.

**Why it matters / what the interviewer checks:** Whether you know the identity attack shapes by evidence, and whether you understand that forged-ticket detection needs correlation across all DCs and servers.

**Follow-up trap:** "Just reset krbtgt now, right?" Not as a reflex. Reset it twice with replication between, plan it as a change, and only after scoping, otherwise the attacker re-forges tickets from a foothold you have not removed.

**L3 checklist:**
- [ ] I can name 4768, 4769 and 4771 and what each shows
- [ ] I can describe golden vs silver ticket detection concepts without tooling
- [ ] I insist on logs from all DCs, with time sync checked

---

**Q5. How do you hunt in the cloud using control-plane logs?**

**Answer:** The control plane is the management API layer: who created, changed or deleted resources and identities. The data plane is the use of the resources, such as reading objects in storage. Control-plane sources include AWS CloudTrail, the Azure Activity Log with Microsoft Entra ID sign-in and audit logs, and Google Cloud Audit Logs. Hypotheses that pay off: new long-lived access keys for existing users, role assumption from unusual sources, logging stopped or retention changed, first use of a new region, policies granting broad permissions, and snapshots shared outside the organisation. Key decisions: collect every account, subscription and region centrally, because attackers use the region nobody watches. Data-plane logging costs more, so enable it selectively for crown-jewel storage. Baseline by principal: humans should arrive through single sign-on, and automation through known roles from known CI addresses. Failure modes: treating cloud as another team's problem, forgetting that events can arrive minutes late, and ignoring the identity provider, which is the real front door. Correlation is the strongest signal: a risky sign-in followed within an hour by new key creation is far stronger than either event alone.

**Example:** CloudTrail, 30 days, 14 accounts. At 02:14 UTC, CreateAccessKey for user deploy-legacy from 198.51.100.77. This user normally acts only from CI egress 192.0.2.10. At 02:19 ListBuckets, at 02:26 GetBucketPolicy on bucket finance-archive-example, at 02:40 a StopLogging call denied by an organisation guardrail policy. Escalated at 02:44; key disabled at 02:58; the identity provider showed no single sign-on session for this user.

**Why it matters / what the interviewer checks:** Whether you can hunt identities and API calls, not just servers, and whether you understand cloud logging coverage and cost choices.

**Follow-up trap:** "CloudTrail is on, so we have full visibility?" No. Ask whether it covers all accounts and regions, whether data events are on for sensitive storage, how long logs are kept, and whether the logging account itself is protected from changes.

**L3 checklist:**
- [ ] I can explain control plane vs data plane in one sentence
- [ ] I name three high-value cloud hunt hypotheses
- [ ] I correlate identity-provider sign-ins with control-plane actions

---

**Q6. How do you measure hunt yield, and how do you decide when to stop a hunt?**

**Answer:** Exit criteria belong in the hunt design, or hunts become open-ended. I set a time box (RECOMMENDED: 3 to 5 analyst-days for a standard hunt) and three stop conditions: hypothesis confirmed, so hand over to IR; hypothesis refuted with validated data, so document and close; or blocked by a data gap, so log the gap and stop. A signal of diminishing returns is when the last day produced no new rare values and results keep converging on known benign activity. For yield, "incidents found" is the wrong single measure, because in a mature environment most hunts should refute their hypothesis. I measure outputs per analyst-day: detections created or improved, visibility gaps found and closed, escalations, benign baselines documented, and hunts converted into scheduled analytics. A programme where most hunts produce a detection or a gap fix is healthy even with zero incidents. The trade-off is that leadership often wants breach numbers, so I show the trend of gaps closed and coverage gained. Failure modes are repeating comfortable hypotheses, counting queries run as productivity, and never retiring a hunt topic.

**Example:** Quarter Q3 2026: 12 hunts, 46 analyst-days. Outputs: 2 escalated incidents, 7 new detections, 4 tuned detections, 5 data gaps (3 closed in the quarter), 1 hunt stopped on day 2 because DNS logs were missing at 40 percent of sites. Total 18 outputs, a yield of 0.39 outputs per analyst-day. Next quarter's target: close the DNS gap and re-run that hunt.

**Why it matters / what the interviewer checks:** Whether you can run hunting as a managed programme that leadership can fund, with honest measures.

**Follow-up trap:** "Zero incidents from hunting this quarter. Should we cut the hunt team?" Say no, and show the detections and gaps it produced. Also say that if a quarter shows no detections and no gaps either, the hypotheses need to change.

**L3 checklist:**
- [ ] I set a time box and stop conditions before a hunt starts
- [ ] I measure outputs per analyst-day, not incidents alone
- [ ] I can defend a refuted hunt as a useful result

---

## Section 2: Detection Engineering

**Q7. Explain the detection-as-code lifecycle you would run.**

**Answer:** Detection-as-code treats rules like software: stored in version control, peer-reviewed, tested and deployed through a pipeline, with an owner and metadata. My lifecycle: an idea arrives from a hunt, intel or an incident. A short design note states the behaviour, the ATT&CK mapping, the data source, expected false-positive sources and triage steps. The rule is written in a portable format such as Sigma, or in the native query language. Unit tests use positive samples (events the rule must catch) and negative samples (known benign events). After peer review, it deploys in shadow mode, meaning it logs results but does not page anyone, for a RECOMMENDED 7 to 14 days while we measure volume and precision. Then it is promoted, monitored and eventually reworked or retired. Every rule carries an owner, version, severity, runbook link and last-validated date. The trade-off is friction; small teams can still use a repository, reviews and manual deploys. Failure modes: edits made directly in the SIEM console that drift from the repository, rules without tests that break silently when a parser changes, and no retirement. I add rule-health checks: a rule that fired weekly but now has zero hits for 30 days raises a detection-team ticket.

**Example:** DET-142 "Service install from VPN pool", pull request #318, 6 positive lab samples and 40 negative samples. Shadow mode 10 days: 23 hits, 21 from the signed patch tool. A signer-and-path exclusion was added; v1.1 promoted at 0.3 alerts per day with 60 percent precision. On day 41, the health check flagged zero hits for 30 days. Cause: a parser update renamed the field ServiceFileName. Fixed in v1.2 with a new unit test.

**Why it matters / what the interviewer checks:** Whether you treat detections as maintained products with tests and owners, not one-off searches.

**Follow-up trap:** "Our analysts need to fix noisy rules fast in the console. Why slow them down?" Allow an emergency change path, but the change must be committed to the repository within one business day, or the next deploy overwrites it and the fix is lost.

**L3 checklist:**
- [ ] I can list the lifecycle stages from idea to retirement
- [ ] I use positive and negative test samples for every rule
- [ ] I monitor rule health, including rules that go silent

---

**Q8. How do you map detection coverage to MITRE ATT&CK without "checkbox theatre"?**

**Answer:** ATT&CK heatmaps go wrong when a technique turns green because one rule mentions it. Coverage is not yes-or-no. A technique like T1059 Command and Scripting Interpreter has many sub-techniques and many procedures, meaning the specific ways attackers carry it out. I score each technique on evidence: is the data source present and healthy, does a rule exist, was it validated by a test in the last RECOMMENDED 90 days, and does a triage runbook exist? Each technique is rated none, telemetry-only, rule-untested or detected-validated. Then I prioritise with a threat model: which techniques do actors relevant to our sector use, and which sit on the paths to our crown jewels? Validated coverage of the top 50 relevant techniques beats "80 percent green" across the whole matrix. The trade-off is political: honest scoring makes the map look worse at first, so I present it as a risk-reduction trend over quarters. Failure modes: counting vendor rules never tested in our environment, mapping one rule to eight techniques to fill the map, and ignoring that log sources break.

**Example:**

| Coverage level (re-scored Nov 2026) | Techniques |
|---|---|
| Claimed "green" on the old heatmap | 212 |
| Detected-validated in the last 90 days | 58 |
| Rule exists, never tested | 83 |
| Telemetry only, no rule | 71 |
| Top-50 priority techniques validated | 21 of 50 (target: 35 by Q2 2027) |

**Why it matters / what the interviewer checks:** Whether you can use ATT&CK as a planning tool and tell leadership the truth about coverage.

**Follow-up trap:** "So our coverage dropped from 212 to 58 techniques?" No. The coverage did not change; the measurement became honest. Show the plan and the quarterly trend for the priority techniques.

**L3 checklist:**
- [ ] I score coverage by evidence levels, not by rule existence
- [ ] I prioritise techniques with a threat model and crown-jewel paths
- [ ] I can explain why "percent green" misleads leadership

---

**Q9. How do you tune Sigma or SIEM rules, and how do you think about false-positive economics?**

**Answer:** Every alert costs analyst time, so I treat noise as a budget problem. Analyst hours per day equals alerts per day multiplied by minutes per triage. Precision is true positives divided by all alerts. A rule firing 40 times a day at 6 minutes each costs 4 hours a day, about half an analyst, for perhaps one true positive a month. My options, from narrowest change to widest: tune the positive condition with context such as parent process, signer, path or user group; raise a threshold; route the rule to risk-based alerting, where it adds a risk score to the entity instead of paging; lower its severity; or retire it. Exclusions must be narrow: full path plus signer plus parent, never a process name alone or a broad wildcard. Each exclusion has an owner, a reason and a review date, and lives in code with a comment. The trade-off is that every exclusion is a place an attacker can hide, so I prefer tightening the condition over adding exclusions. After tuning, I re-run the validation test to prove the true positive still fires. A major failure mode is L1 closing alerts as false positives without reason codes, which leaves no data for tuning.

**Example:** Sigma rule "Encoded PowerShell command line": 38 alerts per day at 7 minutes each, so 4.4 analyst-hours per day. Over 30 days, 1,140 alerts and 2 true positives. Reason codes showed 1,020 from the configuration-management client parent process and 96 from an IT script on \\fs-hq-02\scripts signed by the internal certificate. Tuning: exclude that parent by full path and signer, plus that script path and signer. Result: 2.1 alerts per day, and the lab validation test still fired.

**Why it matters / what the interviewer checks:** Whether you can talk about alert quality in time and money, and tune without creating blind spots.

**Follow-up trap:** "Why not just exclude powershell.exe launched by the management tool's process name?" Because a renamed attacker binary can use the same name. Use full path, signer and parent together, and review the exclusion on a date.

**L3 checklist:**
- [ ] I can calculate analyst-hours per rule from volume and triage time
- [ ] I tune with path plus signer plus parent, never name alone
- [ ] I re-validate the true positive after every tuning change

---

**Q10. How do you onboard a new log source, and what parsing and normalisation failures do you watch for?**

**Answer:** Onboarding is not finished when events arrive. I start from use cases: which detections and hunts need this source, and which fields do they need? Then I check time: the timezone, clock sync and ingestion lag. I map fields to a common schema, so that user, source IP and host mean the same thing across sources. I validate with known test events, set a health monitor with expected volume per hour and a silence alert, and record an owner. Common failures I have seen: local time parsed as UTC, shifting events by hours; command lines truncated at a field limit; usernames as DOMAIN\user in one source and user@domain in another, so correlation silently fails; parser updates renaming fields and breaking rules; events landing in an "unparsed" bucket that no rule reads; and duplicate forwarding that doubles counts and breaks thresholds. The main trade-off is parse at ingest, which gives fast queries but needs re-processing when a parser is wrong, versus parse at search time, which is flexible but slower. I keep the raw event so we can always re-parse. The senior signal is testing parsing with rule unit tests, not by eye.

**Example:** New edge firewall FW-DC-EDGE-01 went live 2026-11-03. After 4 days, a health review found 18 percent of events in the unparsed bucket, because a firmware update added a new log format. Timestamps were sent in IST (UTC+05:30) but parsed as UTC, so events appeared 5 hours 30 minutes in the future. The geo-velocity rule had produced 0 alerts in those 4 days. Fixes: new parser version, timezone setting, unit test with 3 sample lines, and a volume monitor alerting below 60 percent of the 7-day hourly median (RECOMMENDED).

**Why it matters / what the interviewer checks:** Whether you understand that most silent detection failures are data failures, not rule failures.

**Follow-up trap:** "Events are arriving in the SIEM, so onboarding is done?" No. Arrival is step one. Prove parsing, time, field mapping and health monitoring, and prove one real detection fires on the source.

**L3 checklist:**
- [ ] I start onboarding from use cases and required fields
- [ ] I check timezone, clock sync and ingestion lag on day one
- [ ] I keep raw events and add a silence alert per source

---

**Q11. How do you validate detections with purple teaming or atomic tests, and what is your verdict ladder?**

**Answer:** Validation proves a detection works end to end in our environment, not only on paper. In an authorized lab, or an approved production change window, we run a controlled, benign simulation of a technique, such as an Atomic Red Team test or a vendor simulation, with a change ticket. Then we trace the result through every stage. My verdict ladder: not-run (blocked by a prerequisite); prevented (a control stopped it); ran-no-telemetry (a logging gap); telemetry-no-alert (a rule gap); alert-no-triage (a process gap, where the alert fired but nobody handled it correctly); and detected-and-triaged (a pass). Each rung points to a different owner and fix: logging engineering, detection engineering or SOC process. Purple teaming means the red and blue sides work together live, so blue can tune while red re-runs. Decisions: frequency (RECOMMENDED: critical detections quarterly and after major changes) and lab versus production, since a lab is safer but its configuration can differ. Failure modes: counting "prevented" as "detected" when the block never reached the SOC, testing without telling the SOC so a real escalation starts, and leaving test artifacts behind.

**Example:** Change CHG-LAB-0911, lab host LAB-WIN-03, 10 techniques. Results: 3 detected-and-triaged; 2 prevented (1 with a SOC alert, 1 silent block with no alert); 2 telemetry-no-alert; 1 ran-no-telemetry, because PowerShell script block logging was off in the gold image; 1 alert-no-triage, where L1 closed the alert as "probably the test" without checking the ticket; 1 not-run, because a prerequisite was missing. Five fixes were assigned to three different teams.

**Why it matters / what the interviewer checks:** Whether you can find which part of the chain failed, and route each fix to the right owner.

**Follow-up trap:** "EDR blocked the test, so we are covered, right?" Partly. A silent block means the SOC never learns that someone tried. Record it as prevented-no-alert and add alert forwarding for blocks.

**L3 checklist:**
- [ ] I can recite the six-rung verdict ladder in order
- [ ] I map each rung to its owner and type of fix
- [ ] I run tests only with authorization, a ticket and SOC awareness

---

**Q12. How do you detect living-off-the-land (LOLBin) activity, and why do IOCs fail here?**

**Answer:** Living off the land means attackers use tools already on the system and signed by the operating system vendor, such as PowerShell, rundll32, mshta, certutil, wmic, regsvr32 and bitsadmin. Hash IOCs are useless, because the binary is legitimate and identical on every machine. So I detect behaviour and context. Strong signals: unusual parent-child pairs, such as an Office application starting a script host, or a web server process starting a command shell; a binary that rarely talks to the internet making outbound connections; execution from user-writable paths; and renamed system binaries, where the OriginalFileName in Sysmon Event 1 does not match the image name. Prevalence matters: the same command line on 3,000 hosts from a management tool is different from one host at 02:00. The trade-off is that behaviour rules are noisier and need baselining, so strong detections combine two or three weak signals, often through risk-based scoring. The LOLBAS project catalogues these binaries and their abuse categories, which helps coverage planning. A failure mode is blocking binaries outright and breaking admin tools; application control should start in audit mode first.

**Example:** Sysmon Event 1 on WS-HR-0077 at 10:41:02: ParentImage WINWORD.EXE, Image mshta.exe, CommandLine referencing https://docs-share.example/v.hta. Sysmon Event 3 at 10:41:07: mshta.exe connecting to 203.0.113.80 on port 443. The 30-day baseline: mshta.exe with an Office parent on 0 of 2,400 endpoints. A second rule flagged C:\Users\Public\svc.exe whose OriginalFileName was rundll32.exe, meaning a renamed system binary. Both alerts were set to high severity.

**Why it matters / what the interviewer checks:** Whether you can build behaviour-based detections that survive indicator changes, and keep them tuned.

**Follow-up trap:** "Why not just block mshta and certutil everywhere?" You might, after an audit-mode period proves nothing legitimate needs them. Blocking blind breaks admin and vendor tools, and it does not replace detection of the next binary on the list.

**L3 checklist:**
- [ ] I can name four LOLBin behaviour signals that are not hashes
- [ ] I use OriginalFileName to catch renamed binaries
- [ ] I combine weak signals and check prevalence before alerting

---

## Section 3: Incident Response Leadership

**Q13. You are incident commander for a major incident at 3 a.m. What happens in the first 60 minutes?**

**Answer:** As incident commander (IC), I do not do the forensics. I own decisions, roles, tempo and communication. **Minutes 0-10:** declare the incident and its severity, open a dedicated bridge and channel, start a timestamped decision log, and assign roles: technical lead, scribe, communications lead, IT operations liaison and a business owner. If email or identity may be compromised, we move to an out-of-band channel. **Minutes 10-30:** separate confirmed facts from suspicions, estimate the blast radius and which crown jewels are in reach, and set the first objectives: stop the spread, preserve evidence, keep critical services up. **Minutes 30-60:** containment decisions with owners and times, evidence collection before any reimage, the first stakeholder update with the next update time, and early calls to the IR retainer and legal. I run a fixed rhythm (RECOMMENDED: updates every 30 minutes), and each update covers facts, actions, decisions needed and the next update time. Failure modes: an IC doing hands-on work and losing the big picture, too many people on the bridge, unlogged decisions, and containment before scoping that alerts the attacker. I also plan handovers before people burn out, at 8 to 12 hours.

**Example:** INC-L3-2077. 03:02 EDR alert: mass file renames on FS-HQ-02. 03:08 L2 confirms ransomware precursor behaviour. 03:12 IC declares SEV-1. 03:15 bridge open, roles assigned, scribe starts the log. 03:25 facts: 3 servers affected, service account svc-backup used on all three. 03:35 decision: disable svc-backup, network-isolate 3 servers via EDR, collect memory triage first. 03:48 first executive update; next update 04:15. 04:02 IR retainer engaged.

**Why it matters / what the interviewer checks:** Whether you can lead calmly with structure, roles and a decision log, rather than diving into a single host.

**Follow-up trap:** "You are the most skilled analyst there. Why not investigate yourself?" Because nobody else holds the full picture. Hand the keyboard to the technical lead; if the IC is the only expert, appoint a different IC.

**L3 checklist:**
- [ ] I can list the roles I assign in the first 10 minutes
- [ ] I keep a timestamped decision log with owners
- [ ] I set a fixed update cadence with "next update at" every time

---

**Q14. The business does not want you to isolate a domain controller or shut down a service. How do you make the containment decision?**

**Answer:** I frame it as a shared risk decision with the business owner, not a security veto. The inputs are: how confident we are the asset is compromised, what the attacker can do next from it, the business impact of isolation, and whether there are less disruptive options. Containment is a spectrum: monitor only, if the attacker is unaware and we need scope; targeted containment, such as disabling accounts, blocking specific C2 at the egress, or killing sessions; partial isolation, such as restricting a DC so it only talks to other DCs; and full isolation or shutdown. For a DC, evidence of active domain-level abuse, like replication requests from a non-DC or a new Domain Admin, justifies hard containment, because a lost domain costs far more than hours of slow logons. If evidence is only suspicious, I contain around the asset and prepare a clean recovery path. The decision is time-boxed, logged with who decided and why, and has an explicit trigger to escalate. Coordinated containment in one window beats piecemeal steps that warn the attacker. Failure modes: waiting for certainty, shutting down instead of isolating so memory evidence is lost, and deciding alone.

**Example:** 04:06 a new member was added to Domain Admins (4728). 04:10 DC-HQ-02 logged replication-rights access (4662) from non-DC host 10.20.12.42. Payment operations run 24x7 at 3 sites. 04:18 decision by IC and the CIO's delegate: restrict DC-HQ-02 to other DCs only, disable the new admin, block 203.0.113.80 at egress, keep DC-HQ-01 and DC-HQ-03 serving. Impact: 7 minutes of slow logons. Trigger: any further non-DC 4662 means full isolation.

**Why it matters / what the interviewer checks:** Whether you can balance business impact and security risk, and document the decision so it can be defended later.

**Follow-up trap:** "The CFO says no isolation until month-end close finishes. What now?" Do not argue alone or obey silently. Put the risk in writing with the evidence and the options, offer targeted containment now, and escalate to the executive who owns the risk, with the decision logged.

**L3 checklist:**
- [ ] I can describe containment as a spectrum, not on or off
- [ ] I name the evidence that justifies hard containment of a DC
- [ ] I log every containment decision with owner, reason and trigger

---

**Q15. How do you sequence scoping, eradication and recovery, including a persistence sweep?**

**Answer:** The order is scope, contain, eradicate, recover, then monitor. Scoping comes first. I pivot on every indicator and behaviour: accounts used, hosts touched, tools, C2 destinations and the earliest activity, often called patient zero. For each compromised account I ask, "What else did this account touch?" across the full retention window. Eradication happens only when scope is believed complete; otherwise we remove what we can see and the attacker returns through what we missed. The persistence sweep covers the whole estate, not just known hosts: scheduled tasks, services, Run keys, WMI event subscriptions, new local and domain accounts, Group Policy changes, cloud app consents and API keys, VPN and MFA device registrations, and web shells on internet-facing servers. Credential resets go in order: compromised accounts, privileged accounts, service accounts, krbtgt twice if the domain was compromised, then revoke sessions and tokens, all in one coordinated window. Recovery means rebuilding from known-good images, restoring data from backups proven to predate the compromise, and staged reconnection with heightened monitoring (RECOMMENDED: 30 days). Failure modes: reimaging before evidence is collected, resetting passwords while the attacker still watches, and restoring from an infected backup.

**Example:** INC-L3-2077 scope: earliest activity 11 days before detection, a VPN logon by a.rao from 198.51.100.23. Sweep across 2,400 endpoints and 160 servers found 3 malicious scheduled tasks, 1 service, 1 unknown OAuth app consent and 1 extra MFA device on a.rao. All were removed in one window, day 3 from 22:00 to 23:30, together with the credential resets. Backups from day minus 14 were verified clean before restore.

**Why it matters / what the interviewer checks:** Whether you understand that the order of actions decides whether the attacker comes back.

**Follow-up trap:** "We found the malware and reimaged the host. Can we close?" No. One host is not scope. Ask how they got in, which accounts they used, and what persistence exists elsewhere, including identity and cloud.

**L3 checklist:**
- [ ] I scope before eradication and explain why
- [ ] I can list persistence places beyond the endpoint, including identity and cloud
- [ ] I coordinate eradication and resets in a single window

---

**Q16. How do you communicate with executives, stakeholders and regulators during a major incident?**

**Answer:** Different audiences need different content. **Executives** need business impact, what we know and do not know, decisions we need from them, and the next update time, with no jargon and no guessing. **Legal and privacy** teams need facts relevant to obligations, and communications often go under their guidance. **Regulators** receive formal reports through designated channels. In India, CERT-In issued directions in April 2022 under the IT Act that require reporting of specified incident types within a short window counted in hours. I always verify the current timelines and categories with legal at the time, because guidance changes, and sector regulators and data-protection law may add their own obligations. Because the clock may start when the incident is noticed, the IC flags possible reportability in the first hour. Preparation matters most: templates, a decision tree and contacts agreed in advance. My rules: one source of truth, a fixed cadence, facts separated from assessments with confidence labels, and never minimising. "We have no evidence of data theft" is not the same as "no data was taken." Failure modes: technical staff contacting regulators without legal, and telling executives "contained" before scope is complete.

**Example:** INC-L3-2077 executive update, 05:00. Impact: file services for the finance team at HQ are unavailable; payments are running. Known: 3 servers affected, 1 service account misused, attacker access blocked at 04:18. Unknown: whether data left the network; proxy review due by 07:00. Decision needed: approve an emergency change to reset all service accounts tonight. Reportability: legal is assessing CERT-In and contractual obligations; decision by 06:00. Next update: 06:00.

**Why it matters / what the interviewer checks:** Whether you can keep trust under pressure, and whether you know where your authority ends and legal's begins.

**Follow-up trap:** "What is the exact CERT-In reporting deadline?" Do not quote a number from memory as fact. Say it is a short, hours-based window under the 2022 directions, and that you would confirm the current requirement with legal and the official CERT-In site at the time.

**L3 checklist:**
- [ ] I tailor updates by audience: impact, known, unknown, decision, next time
- [ ] I flag possible regulatory reportability in the first hour
- [ ] I keep facts and assessments separate, with confidence labels

---

**Q17. How do you run a post-incident review that actually changes detections?**

**Answer:** I run it blameless and soon, within a RECOMMENDED 1 to 2 weeks while memories are fresh. The core is the attacker timeline. For each attacker step, we ask four questions: did the data exist, which rule should have fired, did it fire, and was it triaged correctly? The answers form a detection gap table, the most valuable output of the review. Each gap becomes a ticketed action with an owner and due date: a new detection, a logging change, a runbook update or a control change. We also measure dwell time (first malicious activity to detection) and time to containment. Then we validate the fixes: replay the technique in an authorized lab and confirm the new rule fires. An action closes only with evidence, not with "done" in a meeting. I track action completion rate as a SOC metric and review open actions at 30, 60 and 90 days. Failure modes: the review becomes blame, the output is a slide deck nobody acts on, actions like "improve monitoring" with no owner, and nobody checking 90 days later whether anything changed.

**Example:** INC-L3-2077 review, 9 attacker steps. Detected: 2 (steps 8 and 9). Gap table: 4 telemetry-no-alert, 2 ran-no-telemetry, 1 alert-no-triage. Result: 11 actions, 9 closed within 45 days with validation evidence. Dwell time was 11 days. In a lab replay on day 52 under CHG-LAB-0988, the new rules fired at step 2, about 40 minutes after the simulated initial access.

**Why it matters / what the interviewer checks:** Whether incidents make your SOC measurably better, and whether you can close the loop with evidence.

**Follow-up trap:** "The root cause was a user clicking a phishing link. Action: more awareness training?" That is not enough. Ask why the payload ran, why it was not detected for 11 days, and which controls and rules failed. Training alone does not fix detection gaps.

**L3 checklist:**
- [ ] I build a per-step detection gap table from the timeline
- [ ] Every action has an owner, due date and validation evidence
- [ ] I review open actions at 30, 60 and 90 days

---

## Section 4: SOC Metrics & Quality

**Q18. Which SOC metrics matter at L3, and what are their limits?**

**Answer:** Metrics should drive decisions, and I need to know each one's limits. **MTTD** (mean time to detect) depends on knowing when the attack started, which we only know for incidents we caught, so it is biased toward the easy ones. I use medians and percentiles split by severity, because averages hide outliers. **MTTR** is ambiguous: respond, contain or resolve? I define it, and time to containment is usually the most meaningful. **Detection coverage** should be validated coverage of prioritised techniques, as in Q8. **False-positive rate** is better expressed as precision per rule and analyst minutes per true positive. **Escalation quality** is the share of L1 escalations that L2 accepts, plus the share of L1 closures that QA later reopens as missed true positives. **Dwell time** comes from incidents and hunts. I add leading indicators: log-source health and rule validation recency. And I pair metrics so one cannot be gamed alone: speed with quality, such as time to acknowledge with reopen rate. The failure mode is reporting volume, like "we handled 40,000 alerts", as success, when it might really mean poor tuning.

**Example:** November 2026 (RECOMMENDED targets in brackets): median time to acknowledge critical alerts 11 minutes (15); 90th percentile 48 minutes, mostly at night; median time to containment for SEV-1 and SEV-2, 2.6 hours (4); L2 acceptance of L1 escalations 71 percent (70 or more); QA reopen rate 3.2 percent (under 5); validated priority coverage 21 of 50; log sources within expected volume 93 percent (98).

**Why it matters / what the interviewer checks:** Whether you can use numbers honestly, define them precisely and spot how they mislead.

**Follow-up trap:** "Our MTTD is 4 minutes. Great, right?" Not necessarily. It only measures attacks we caught. Ask about dwell time from incidents found by hunting or outside parties, which shows what the detections missed.

**L3 checklist:**
- [ ] I define MTTR precisely and prefer medians and percentiles
- [ ] I pair every speed metric with a quality metric
- [ ] I include leading indicators such as log health and validation recency

---

**Q19. How do you run a metrics review and argue for headcount or tooling with numbers?**

**Answer:** I build a case that leadership can test: current state in numbers, risk in business terms, options with cost and expected change, and how we will measure success. The core is a capacity model. Demand is alerts per month multiplied by median handling time, plus investigations, hunts and project work. Capacity is analysts multiplied by shifts multiplied by productive hours. Productive hours are not 8 a day; I plan with a RECOMMENDED 5 to 5.5 hours per shift after breaks, meetings, training and handover. Where demand exceeds capacity, the evidence shows up as growing queue age, SLA breaches and cancelled hunts. Then I present options in cost order: tune the noisiest rules first, automate enrichment with SOAR second, and add headcount third. Showing that the cheaper options were tried first builds credibility. I express risk in plain terms, for example "critical alerts at night waited a median 52 minutes against a 15-minute target." The monthly metrics review has a fixed agenda: trends, anomalies, last month's actions, and decisions needed. Failure modes: asking for a tool to fix a process problem, and showing raw counts without a trend or target.

**Example:** Demand per month: 9,800 alerts at 5 minutes each is 817 hours; 120 investigations at 3 hours each is 360 hours; hunting 80 hours. Total 1,257 hours. Capacity: 10 analysts, 20 shifts each, 5.5 productive hours, is 1,100 hours, a 157-hour gap. Tuning the top 10 rules cut alerts by 30 percent, saving 245 hours. SOAR enrichment saving 1.5 minutes per alert on the remaining 6,860 alerts saves another 171 hours. Total demand fell to 841 hours, inside capacity. The headcount request shrank from 4 analysts to 2, justified by night-shift coverage, where critical alerts waited a median 52 minutes, and by growing hunting from 80 to 240 hours a month.

**Why it matters / what the interviewer checks:** Whether you can speak the language of budget owners and earn trust with transparent maths.

**Follow-up trap:** "Can't SOAR replace the analysts you are asking for?" Say which steps SOAR can automate, such as enrichment and ticket creation, and show the hours saved. Then show that judgement work, like investigations and hunting, still needs people.

**L3 checklist:**
- [ ] I can build a demand vs capacity model with productive hours
- [ ] I present options in cost order: tune, automate, then hire
- [ ] I run a fixed-agenda monthly metrics review

---

**Q20. How do you quality-check L1 and L2 work, coach analysts and improve runbooks?**

**Answer:** I run QA on a sample every week: a random sample of closed tickets (RECOMMENDED: about 5 percent, with at least 10 per analyst per month) plus every closure on high-severity rules. I score with a rubric: correct verdict, evidence recorded (raw logs and queries), reasoning written, enrichment done, timeliness and escalation clarity. If a verdict was wrong, the ticket is reopened. Feedback is one-to-one and private, with a concrete better path. It is coaching, not punishment. Patterns across analysts point to the system, not the people: if four analysts get the same alert wrong, the runbook or the rule is the problem. Every runbook has an owner, version and last-reviewed date. QA findings and incidents trigger updates, and L1 analysts can propose edits. Calibration sessions keep scoring fair: L2 and L3 reviewers score the same 5 tickets independently, then compare. The trade-off is time; QA takes senior hours, so I focus it on the riskiest rules. Failure modes: QA that only measures speed, a single reviewer with personal bias, and runbooks written once and never updated.

**Example:** October 2026 QA: 180 tickets sampled, 14 with issues (7.8 percent). 9 of the 14 were on rule DET-077 "impossible travel". Analysts had closed them as "VPN" without checking the VPN egress list or the MFA method. Runbook DET-077 v2 added a step: compare the source IP with VPN egress range 192.0.2.0/28 and check the MFA method used. In November, errors on DET-077 fell from 9 to 1.

**Why it matters / what the interviewer checks:** Whether you can raise the quality of a whole team, not just your own work, and fix systems before blaming people.

**Follow-up trap:** "An analyst keeps making the same mistake after feedback. What now?" Check the system first: runbook, rule and training. If those are sound, set a written improvement plan with clear expectations and pairing, and involve the manager. Never shame anyone in public channels.

**L3 checklist:**
- [ ] I can describe a QA sampling rule and scoring rubric
- [ ] I look for patterns across analysts before blaming one person
- [ ] I tie QA findings to versioned runbook updates

---

## Section 5: SOC Architecture

**Q21. How would you design a log pipeline at scale, including retention tiers and cost?**

**Answer:** I design in layers. **Collection:** agents, syslog, API pulls and cloud-native exports. **Transport and buffer:** a queue, so a SIEM outage or maintenance window does not lose data. **Processing:** parse, normalise, enrich and route. **Storage tiers** and **analytics** sit on top. The key decision is routing by value. High-value security events, such as authentication, process creation, DNS, EDR and cloud control plane, go to the hot SIEM. High-volume, low-value data, such as verbose firewall allow logs or debug application logs, goes to cheaper data-lake or object storage that can be searched on demand. Retention tiers: hot (RECOMMENDED 30 to 90 days, fast search), warm (up to a year) and cold archive set by legal and regulatory needs. In India, CERT-In directions include log retention requirements; confirm the current period with compliance. Filtering should drop noisy fields or summarise flows, not drop whole security event types. Many SIEMs price by ingest volume, so I estimate gigabytes per day per source. For reliability I add health monitors, a dead-letter queue for events that fail parsing, and backpressure handling. Failure modes: dropping events to save cost without a detection review, no buffer, and no time sync.

**Example:** 4,000 endpoints and 220 servers produce 610 GB per day raw: firewall 260, EDR 140, Windows 90, proxy 60, DNS 35, cloud 25. Decision: firewall allow traffic is summarised into 5-minute flow records (60 GB per day to hot) while the full raw stream (260 GB per day) goes to the data lake. Hot SIEM ingest falls from 610 to 410 GB per day, about 33 percent lower. Retention: 90 days hot, 365 days in the lake. Every routing change was reviewed against active detection rules first.

**Why it matters / what the interviewer checks:** Whether you can balance cost, speed and completeness, and protect detection quality while saving money.

**Follow-up trap:** "Can we just drop firewall logs to save money?" Not without checking which detections and investigations use them. Route and summarise instead, keep the raw data cheaply, and record the decision.

**L3 checklist:**
- [ ] I can draw collection, buffer, processing, storage and analytics layers
- [ ] I route data by detection value, not by habit
- [ ] I review active rules before any filtering change

---

**Q22. How do you choose between a SIEM, a data lake, XDR and SOAR?**

**Answer:** They are not either-or; they do different jobs. A **SIEM** gives real-time correlation across sources, rules and case management; it is strong but often expensive per gigabyte. A **data lake** gives cheap storage, long retention and large-scale hunting, with the schema applied at search time; it is weaker for real-time alerting and needs data engineering skills. **XDR** (extended detection and response) is vendor-integrated detection and response across that vendor's endpoint, identity, email and cloud products, with rich context and built-in actions. It is fast to value but creates lock-in and is blind outside the vendor's stack. **SOAR** (security orchestration, automation and response) automates workflows such as enrichment, tickets and approved containment. It multiplies analysts, but automating a bad process just makes bad outcomes faster. I choose by team skills, data volume, retention requirements, the existing stack and where detections should run. A common mature pattern: XDR for endpoint and identity response, the SIEM for cross-source correlation of high-value logs, a lake for bulk data and retention, and SOAR for workflows. Failure modes: duplicate alerts from XDR and SIEM on the same event, a lake with no data engineers, and auto-containment without guardrails.

**Example:** A synthetic mid-size lender with 3,000 users and a 6-person SOC. Design: XDR on all endpoints and identities; SIEM ingesting 180 GB per day of identity, DNS, VPN, cloud and XDR incidents, but not raw EDR telemetry; data lake holding 400 GB per day of raw firewall and proxy logs for 1 year. SOAR runs 14 playbooks. Auto-isolation is allowed only for workstations, never for servers tagged tier-0 such as DC-HQ-01, which need human approval.

**Why it matters / what the interviewer checks:** Whether you can design for your team's real skills and budget, not just repeat vendor slogans.

**Follow-up trap:** "If we buy XDR, can we drop the SIEM?" Maybe for a small, single-vendor shop. Otherwise ask what covers non-vendor sources, long retention, custom correlation and regulator log requests, and who owns the detections.

**L3 checklist:**
- [ ] I state each platform's job and weakness in one line
- [ ] I design guardrails for automated containment
- [ ] I prevent duplicate alerting between XDR and SIEM

---

**Q23. On a limited budget, how do you prioritise identity, endpoint and network telemetry?**

**Answer:** I prioritise by where attacks succeed and by detection value per unit of cost. My order: **1. Identity** first: identity provider sign-in and audit logs, plus domain controller security logs for authentication and privilege changes. Most intrusions pass through identity, and the volume is low. **2. Endpoint** next: EDR on every endpoint and server, or Sysmon with a tuned configuration plus Windows audit policy with process command lines. This gives process, parent and network-per-process context. **3. Internet edge:** VPN, email security, DNS and proxy. DNS is cheap visibility into C2. **4. Cloud control plane.** **5. Internal network** flow records or NDR (network detection and response) for lateral movement, which is valuable but costly. Coverage beats depth: EDR on 95 percent of assets is better than premium sensors on half. I measure gaps by comparing the asset inventory with the sensors actually reporting. The trade-off: network sensors see unmanaged devices, like IoT or OT systems, that endpoint agents cannot, so environments with a lot of those may move network earlier. Failure modes: buying NDR while 30 percent of endpoints lack EDR, or ingesting all firewall allow logs while domain controller logs are missing.

**Example:** 1,200 endpoints and 90 servers. Before: EDR reporting on 72 percent of endpoints; DC events 4768 and 4769 not forwarded; full firewall logs ingested at 120 GB per day. Plan: EDR to 97 percent coverage in 60 days through a weekly inventory diff; DC Kerberos and privilege events forwarded at 6 GB per day; firewall allow logs summarised to cut 70 GB per day, which pays for the DC logs and DNS logging. NDR deferred to the next budget year.

**Why it matters / what the interviewer checks:** Whether you can make clear priority calls with a defensible order and the numbers behind it.

**Follow-up trap:** "Why not network first? It sees everything." It sees connections, not identities or processes, and encryption hides much of the content. Say network moves up only when unmanaged devices are a major part of the attack surface.

**L3 checklist:**
- [ ] I can give my telemetry priority order with a reason for each
- [ ] I measure sensor coverage against the asset inventory
- [ ] I fund new sources by cutting low-value volume

---

**Q24. How do zero trust and segmentation help detection, and what SOC maturity roadmap would you propose?**

**Answer:** Zero trust means no implicit trust based on network location; every access is checked against identity, device health and policy. Segmentation splits the network so systems can only talk where needed. Both shrink attack paths and make detection easier. If a workstation should never connect to another workstation over SMB, the file-sharing protocol, then any such attempt is a high-signal alert. Policy enforcement points, such as identity-aware proxies, ZTNA gateways and microsegmentation agents, log every allow and deny decision with the identity attached, which is excellent telemetry. Denied connections become tripwires, and deception, such as honey accounts and honey tokens, adds alerts with near-zero false positives. For the roadmap I use phases tied to measurable outcomes over 12 to 24 months: **visibility** (asset inventory, critical log sources, EDR coverage of 95 percent or more), **detection quality** (detection-as-code, validation, coverage of priority techniques), **proactive** (hunting programme, purple teaming, automation) and **optimise** (metrics-driven, threat-informed decisions). A maturity model such as SOC-CMM is a useful reference, not a scorecard to game. Failure modes: buying a "zero trust" product without asset and identity hygiene, and a roadmap made of tools instead of outcomes.

**Example:** Workstation-to-workstation SMB was blocked across 10.20.12.0/22. The baseline after the block was 0 to 2 denied attempts per day, from one helpdesk tool that was then fixed. On day 47, WS-ENG-0150 produced 61 denied SMB attempts to 34 peers in 4 minutes. The deny-log rule alerted within 2 minutes, the host was isolated by 10:22, and the lateral movement attempt was stopped at its first step.

**Why it matters / what the interviewer checks:** Whether you see architecture as a detection tool and can plan maturity in measurable stages.

**Follow-up trap:** "We bought a zero-trust platform, so are we mature now?" No. Ask whether assets and identities are inventoried, whether deny logs reach the SOC, and which detections use them. Maturity is measured by outcomes, not purchases.

**L3 checklist:**
- [ ] I explain how deny logs and segmentation create high-signal alerts
- [ ] I can present a phased roadmap with measurable outcomes
- [ ] I treat maturity models as references, not scorecards

---

## Master L3 Interview Checklist

### 7 days before
- [ ] Prepare 5 stories from your own work in Decide -> Evidence -> Trade-off -> Outcome form (one hunt, one detection, one incident, one metric, one design)
- [ ] Remove client names, real IPs and real hostnames from every story
- [ ] Rehearse all 24 Examples aloud, under 2 minutes each
- [ ] Re-read MITRE ATT&CK pages for 5 techniques you claim to know deeply
- [ ] Practise one whiteboard: draw a log pipeline with retention tiers and costs
- [ ] Have a friend fire the 24 follow-up traps at you in random order

### Day before
- [ ] Research the company: sector, likely regulators, public incidents, SOC size if known
- [ ] Prepare a 60-second "my approach to detection and response" summary
- [ ] Re-read the metrics answers (Q18-Q20) and know your own team's real numbers in rounded form
- [ ] Sleep; a tired L3 candidate guesses, and panels notice guessing

### In the room
- [ ] Decide first, then give evidence; avoid starting with "it depends"
- [ ] Say "RECOMMENDED starting point, tuned to baseline" whenever you quote a threshold
- [ ] When you do not know, say what you would check and where
- [ ] Draw timelines and pipelines on the whiteboard; numbers make answers credible
- [ ] Name the trade-off and the failure mode in every design answer

### Questions to ask them
- [ ] How do you decide which detections to build next, and who owns them?
- [ ] How often are critical detections validated, and what happened in the last test?
- [ ] What does your post-incident review process change, with an example?
- [ ] Which SOC metrics does leadership actually look at each month?
- [ ] What would success in this role look like after 90 days?

---

## Rapid-Fire Index (24 Questions)

| Q | Domain | One-line hook |
|---|---|---|
| Q1 | Threat Hunting | Hypothesis = behaviour + scope + data; ends in findings, detection, gaps |
| Q2 | Threat Hunting | IOC sweep asks "this infrastructure?"; hunt asks "this behaviour?" |
| Q3 | Threat Hunting | Beacons: count, CV, prevalence, then pivot to process |
| Q4 | Threat Hunting | Kerberos shapes across all DCs; forged tickets lack matching issuance |
| Q5 | Threat Hunting | Control plane: keys, roles, regions, logging changes, correlated with sign-ins |
| Q6 | Threat Hunting | Time box + stop conditions; measure outputs per analyst-day |
| Q7 | Detection Engineering | Rules as code: tests, shadow mode, owner, health checks |
| Q8 | Detection Engineering | Score ATT&CK by evidence; top-50 validated beats 80 percent green |
| Q9 | Detection Engineering | Alerts x minutes = cost; tune by path + signer + parent |
| Q10 | Detection Engineering | Onboarding = use cases, time, schema, tests, silence alert |
| Q11 | Detection Engineering | Verdict ladder: each rung has a different owner |
| Q12 | Detection Engineering | LOLBins: behaviour, parent, network, OriginalFileName, prevalence |
| Q13 | IR Leadership | IC owns roles, log, tempo; never the keyboard |
| Q14 | IR Leadership | Containment is a spectrum, time-boxed, with a trigger |
| Q15 | IR Leadership | Scope before eradication; sweep identity and cloud too |
| Q16 | IR Leadership | Impact, known, unknown, decision, next update; verify CERT-In timelines with legal |
| Q17 | IR Leadership | Per-step gap table; close actions only with evidence |
| Q18 | Metrics & Quality | Medians, defined MTTR, paired speed and quality metrics |
| Q19 | Metrics & Quality | Capacity model; tune, automate, then hire |
| Q20 | Metrics & Quality | QA sampling + rubric; patterns fix runbooks, not people |
| Q21 | Architecture | Layers + buffer; route by value; tiers by need |
| Q22 | Architecture | SIEM, lake, XDR, SOAR each do one job; guard automation |
| Q23 | Architecture | Identity, endpoint, edge, cloud, then network; coverage beats depth |
| Q24 | Architecture | Segmentation creates tripwires; roadmap by outcomes |

---

## Sources

- MITRE ATT&CK - https://attack.mitre.org/ (techniques such as T1059, T1558 Steal or Forge Kerberos Tickets, T1053.005, T1218 System Binary Proxy Execution)
- SigmaHQ - Sigma rule format and rule repository - https://github.com/SigmaHQ/sigma
- Microsoft Learn - Sysmon (Sysinternals) - https://learn.microsoft.com/sysinternals/downloads/sysmon
- Microsoft Learn - Windows security auditing and advanced audit policy (events 4624, 4662, 4728, 4768, 4769, 4771, 7045) - https://learn.microsoft.com/windows/security/threat-protection/auditing/
- NIST SP 800-61 - Computer Security Incident Handling Guide / Incident Response Recommendations - https://csrc.nist.gov/pubs/sp/800/61/r3/final
- SANS Institute - threat hunting and incident response whitepapers and reading room - https://www.sans.org/white-papers/
- LOLBAS Project - https://lolbas-project.github.io/
- Atomic Red Team - https://atomicredteam.io/
- CERT-In (Indian Computer Emergency Response Team) - official directions and reporting guidance - https://www.cert-in.org.in/
- SOC-CMM (SOC Capability Maturity Model) - https://www.soc-cmm.com/
