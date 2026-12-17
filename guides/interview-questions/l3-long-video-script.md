# Advanced SOC L3 Interview: 24 Questions, 5 Domains — Long-Video Narration Script

The Blue Team Files | SOC Interview Series · L3 · Long video

- **Runtime target:** about 16 minutes 45 seconds of narration (15-20 minute window), at 145 words per minute; pauses and visuals add roughly 30-60 seconds
- **Spoken word count:** 2,429 words (narration lines only, the `>` marker excluded; bracketed cues sit on their own lines and are not counted)
- **Synthetic-data note:** every host, IP, user, ticket, time and number in this script is invented for training. IPs use only 192.0.2.x, 198.51.100.x, 203.0.113.x and 10.20.x.x lab ranges; domains end in .example. Thresholds and targets are RECOMMENDED starting points to tune, not vendor-official values. Testing is mentioned only for authorized labs or approved change windows.
- **Slide-mapping note:** slide references like [SLIDE S05] point to the 20-slide deck `l3-deck-content.md`. Examples Ex1-Ex12 match the deck. The 24 questions are in `l3-guide.md`.
- **Format note:** lines starting with `>` are spoken, verbatim. Everything in square brackets is a stage cue: not spoken, not counted.

## Timing Table

| Chapter | Target time | Cumulative | Spoken words |
|---|---|---|---|
| Ch0 Hook + Agenda | 1:30 | 1:30 | 218 |
| Ch1 Threat Hunting | 2:56 | 4:26 | 425 |
| Ch2 Detection Engineering | 2:55 | 7:21 | 422 |
| Ch3 IR Leadership | 3:07 | 10:28 | 451 |
| Ch4 Metrics & Quality | 1:58 | 12:26 | 286 |
| Ch5 Architecture | 2:12 | 14:38 | 318 |
| Ch6 Rapid-fire Recap + Quiz + Close | 2:07 | 16:45 | 309 |
| **Total** | **16:45** | | **2,429** |

---

## Ch0 — Hook + Agenda [SLIDE S01, S02, S03]

[VISUAL: black screen, then a SOC wall display at night. A single amber alert pulses: "FS-HQ-02 · mass file rename · 03:02".]

> Twenty-four questions. Five domains. One way of answering that senior interview panels trust.

[PAUSE]

> This video is for you if you are going for an L3 role. That means senior analyst, threat hunter, detection engineer, or incident response lead.

> At L3, nobody asks you what a SIEM is. They ask what you would decide at three in the morning, with half the facts, and the business shouting.

[SLIDE S01]

> By the end, you will be able to design a hunt, defend a detection, lead the first hour of a major incident, argue with numbers, and sketch a log pipeline on a whiteboard.

[SLIDE S02]

[VISUAL: five chapter cards slide in with timestamps.]

> Here is the plan. Five chapters, in this order. Chapter one, threat hunting, at about one thirty. Chapter two, detection engineering, at four twenty-five. Chapter three, incident response leadership, at seven twenty. Chapter four, metrics and quality, at ten thirty. Chapter five, architecture, at twelve twenty-five. Then a rapid-fire recap and a quiz.

[TRANSITION]

> Every answer uses one frame. Decide. Evidence. Trade-off. Outcome. Say your decision first. Back it with facts. Name what it costs. Then say how you will know it worked.

[SLIDE S03]

> Keep this in mind. At three oh two, an alert fires on a file server. By three forty-eight, you have briefed the executives. Every minute in between is an L3 decision. We will come back to it.

---

## Ch1 — Threat Hunting [SLIDE S04, S05, S06]

[SLIDE S04]

[VISUAL: diagram of five domains; the "Threat hunting" branch glows teal.]

> Let's start with threat hunting. A threat hunt is a search led by a person, not a rule. It assumes our detections have already missed something.

[SLIDE S05]

> A good hunt starts with a hypothesis. A hypothesis is a testable statement. It names a behaviour, where it would show up, and which data would prove it.

> Here is a weak one. "Look for bad PowerShell." Here is a strong one. "An attacker with a stolen VPN session is installing remote services on servers, and our rules miss it because they only watch workstations."

[POINT TO step 2 on S05]

> Before you hunt, check the data. Do you have the service install events? Do you have network logons from the servers? Are thirty days kept? If not, that gap is your first finding. And it is a real output.

> Then set a time box. A recommended starting point is three to five analyst days. Agree on when you stop. You stop when the hypothesis is confirmed, refuted with good data, or blocked by a data gap.

> Every hunt ends with three outputs. Findings. A detection proposal. And a list of data gaps.

> Know the difference between a hunt and an IOC sweep. IOC means indicator of compromise, like a known bad IP or file hash. An IOC sweep asks, "did this exact infrastructure touch us?" A hunt asks, "does this behaviour exist here?" Indicators change in hours. Behaviour lasts.

[TRANSITION]

[SLIDE S06]

[B-ROLL: scrolling proxy log lines, timestamps blurred, synthetic hostnames visible.]

> Example. Ex2. A beaconing hunt. Beaconing is malware calling home to its command-and-control server on a regular schedule.

> We take twenty-four hours of proxy logs. Two point one million connections. Thirty-eight thousand four hundred pairs of source and destination.

> We keep pairs with at least fifty connections, very regular timing, and a destination that three hosts or fewer ever contact. Those are recommended starting values.

> Forty-one pairs survive. Thirty-seven are signed software updaters. Four are left.

[POINT TO the WS-ENG-0142 line]

> The top one is workstation W S E N G zero one four two. It calls a domain called telemetry dot update-check dot example. Every three hundred seconds, give or take twelve. Same response size every time. The domain is nine days old. And the process is rundll32, running from the user's AppData folder. We escalate.

[PAUSE]

> What the panel is really testing: can you turn statistics into a shortlist, and explain what each filter might hide?

[ASK THE ROOM]

> Your question. Your hunt found nothing. What do you report?

[PAUSE]

> Expected answer. Not "we are clean." You say the hypothesis was refuted for the data window you validated. Then you share what you proved you can see, the saved query, and any gaps.

---

## Ch2 — Detection Engineering [SLIDE S07, S08, S09, S10]

[TRANSITION]

[SLIDE S07]

> Chapter two. Detection engineering. This is the craft of building alerts that catch real attacks without drowning your team.

> At L3, rules are treated like software. We call this detection-as-code. Every rule lives in version control. It has tests, a reviewer, an owner, and a review date.

> The lifecycle goes like this. Design the behaviour. Write the rule, often in Sigma, which is a shared rule format. Test it with events it must catch, and events it must ignore. Run it in shadow mode, where it logs but does not page anyone. Then promote it, and watch its health.

[POINT TO step 5 on S07]

> Health matters. One of our rules fired every week, then went silent for thirty days. Not because attackers stopped. A parser update had renamed a field. A silence check caught it.

[SLIDE S08]

> Next, coverage. MITRE ATT&CK is a public catalogue of attacker techniques. Many teams paint a heatmap green when one rule mentions a technique. That is checkbox theatre.

> Score by evidence instead. Is the data healthy? Does a rule exist? Was it tested recently? Is there a runbook? In our example, two hundred and twelve green techniques became fifty-eight validated ones. The defence did not get weaker. The measurement got honest.

[TRANSITION]

[SLIDE S09]

[VISUAL: big number "4.4 h/day" in amber.]

> Example. Ex5. The cost of one noisy rule.

> A rule looks for encoded PowerShell. It fires thirty-eight times a day. Each alert takes seven minutes to triage. That is four point four analyst hours, every single day.

> Over thirty days, it fired one thousand one hundred and forty times. It found two real attacks.

> The reason codes showed most noise came from one management tool, and one signed IT script. So we tuned by full path, signer, and parent process. Never by process name alone, because an attacker can rename a file.

> Volume fell to two point one alerts a day. Then we re-ran the lab validation test. The real attack still fired.

[SLIDE S10]

> That last step is validation. We run a safe, authorized simulation and grade the result on a verdict ladder. Detected. Prevented. Ran with no telemetry. Telemetry but no alert. Alert but no triage. Or not run. Each rung points to a different team to fix it.

[PAUSE]

> What the panel is really testing: do you treat detections as maintained products, and can you talk about noise in hours and money?

[ASK THE ROOM]

> Your question. The EDR silently blocked a validation test. No alert reached the SOC. Is that detected?

[PAUSE]

> Expected answer. No. It is prevented, but silent. The SOC never learned that someone tried. You fix it by forwarding blocks as alerts.

---

## Ch3 — IR Leadership [SLIDE S11, S12, S13, S14]

[TRANSITION]

[VISUAL: return to the 03:02 alert from the hook.]

[SLIDE S11]

> Chapter three. Incident response leadership. Back to three a.m.

> In a major incident, someone is the incident commander, or IC. The IC owns decisions, roles, tempo, and communication. The IC does not do the forensics.

> In the first ten minutes, declare the incident and its severity. Open a bridge. Start a decision log with times. Assign a technical lead, a scribe, a comms lead, an operations contact, and a business owner.

> From ten to thirty minutes, separate facts from suspicions. What is confirmed? What can the attacker reach next?

> From thirty to sixty minutes, contain, with owners and times. Collect evidence before anyone rebuilds a machine. Send the first update, and always say when the next one comes.

[SLIDE S12]

> Now the hard part. Containment. Containment means limiting what the attacker can do. It is not on or off. It is a spectrum, from watching quietly to full isolation.

[B-ROLL: server room, a hand hovering over a network cable, not pulling it.]

> Example. Ex7. At four oh six, someone is added to Domain Admins. At four ten, a workstation uses replication rights on domain controller D C H Q zero two. Replication rights let a machine copy password data from the domain. A workstation should never do that.

> Payment operations run all night at three sites. The business does not want an outage.

> At four eighteen, the IC and the CIO's delegate decide together. Restrict that domain controller so it only talks to the other domain controllers. Disable the new admin. Block the outside address at the firewall. The cost is about seven minutes of slow logons.

> And they write a trigger. If any workstation touches replication rights again, they isolate fully.

[POINT TO the "Cost" card on S12]

> Notice what they did not do. They did not shut the server down. Shutting down destroys memory evidence and breaks logons everywhere.

[SLIDE S13]

> Then the order. Scope first. Then contain, eradicate, recover. If you remove what you can see before you know the full scope, the attacker comes back through what you missed. In our sweep, one foothold was an extra MFA device on a user account. Most teams forget that one.

[SLIDE S14]

> And communication. Executives need impact, what we know, what we do not know, the decision we need, and the next update time. For regulators in India, CERT-In directions from twenty twenty-two require reporting within a short window measured in hours. Do not quote a number from memory. Confirm the current rule with legal.

[PAUSE]

> What the panel is really testing: can you lead calmly, share risk decisions with the business, and write them down?

[ASK THE ROOM]

> Your question. The finance head says no isolation until month-end close. What do you do?

[PAUSE]

> Expected answer. Put the risk in writing with the evidence. Offer targeted containment now. Escalate to the executive who owns the risk. Log the decision.

---

## Ch4 — Metrics & Quality [SLIDE S15]

[TRANSITION]

[SLIDE S15]

> Chapter four. Metrics and quality.

> A metric is only useful if it drives a decision. And every metric has a weakness.

> MTTD means mean time to detect. But you only know when an attack started for attacks you caught. So a great MTTD can hide the ones you missed.

> MTTR is worse. Does R mean respond, contain, or resolve? Define it. Time to containment is usually the most useful.

> Use medians and percentiles, not just averages. And pair every speed metric with a quality metric. Fast closures mean nothing if quality checks reopen them as missed attacks.

[POINT TO the p90 value]

> Example. Ex10. In November, the median time to acknowledge a critical alert was eleven minutes. The target was fifteen. Looks great.

> But the ninetieth percentile was forty-eight minutes. Almost all of those slow ones were at night. The median hid a night-shift problem.

[VISUAL: capacity bar chart, demand above the capacity line, then dropping after tuning.]

> That is how you argue for headcount. Build a capacity model. Demand is alerts times minutes, plus investigations and hunts. Capacity is analysts times shifts times productive hours. Plan with about five and a half productive hours per shift, not eight.

> Then show the cheap fixes first. Tune the noisy rules. Automate the enrichment. Only then ask for people. Leaders trust a request that has already tried the cheaper options.

> And quality checks on L1 work are coaching, not punishment. If four analysts get the same alert wrong, the runbook is wrong. Fix the system first.

[PAUSE]

> What the panel is really testing: can you use numbers honestly, and turn them into a budget case?

[ASK THE ROOM]

> Your question. Your MTTD is four minutes. Is that enough?

[PAUSE]

> Expected answer. No. It only measures what you caught. Look at dwell time from incidents found by hunts or by outside parties.

---

## Ch5 — Architecture [SLIDE S16, S17]

[TRANSITION]

[SLIDE S16]

> Chapter five. Architecture.

> A log pipeline has layers. Collect the events. Buffer them in a queue, so an outage does not lose data. Parse and enrich them. Then route each source to the right storage tier.

> The key idea is routing by value. Identity, endpoint, DNS and cloud logs go to the hot SIEM, where search is fast and rules run in real time. Huge, low-value logs go to a cheaper data lake.

[B-ROLL: data flowing through pipes, splitting into two streams.]

> Example. Ex11. Four thousand endpoints and two hundred twenty servers. Six hundred ten gigabytes a day raw. Firewall allow logs are the biggest source. So we summarise them into five-minute flow records for the SIEM, and send the full raw stream to the lake.

> Hot ingest drops from six hundred ten to four hundred ten gigabytes a day. About a third less. Nothing is thrown away. And before any change, we check which rules depend on that data.

[SLIDE S17]

> On a small budget, what do you collect first? My order is identity, then endpoint, then the internet edge and cloud, then internal network sensors.

> Identity comes first because most intrusions pass through it, and the volume is low. For endpoints, coverage beats depth. Good sensors on ninety-five percent of machines beat premium sensors on half.

> And zero trust helps detection. Zero trust means no access is trusted just because of network location. When workstations are blocked from talking to each other, every denied attempt becomes a tripwire.

[POINT TO the Ex12 card]

> In our example, one workstation produced sixty-one denied connections to thirty-four peers in four minutes. The alert fired within two minutes. Lateral movement stopped at step one.

[PAUSE]

> What the panel is really testing: can you balance cost, speed and completeness, without quietly losing detection?

[ASK THE ROOM]

> Your question. Can we just drop firewall logs to save money?

[PAUSE]

> Expected answer. Not before checking which rules and investigations use them. Summarise and route instead, keep the raw data cheaply, and record the decision.

---

## Ch6 — Rapid-fire Recap + Quiz + Close [SLIDE S18, S19, S20]

[TRANSITION]

[SLIDE S18]

[VISUAL: five quiz cards appear one at a time; five-second timer on each.]

> Quiz time. Five questions. Pause the video and answer out loud.

> Question one. Your hunt found nothing. What do you report? Answer. The hypothesis was refuted for the validated data window, plus what you can see, the saved query, and the gaps.

[PAUSE]

> Question two. A rule fires forty times a day at six minutes each. Answer. That is four analyst hours a day. Check reason codes, tighten by path, signer and parent, then re-run the validation test.

[PAUSE]

> Question three. The EDR silently blocked a validation test. Answer. Prevented, but silent. Forward blocks to the SOC.

[PAUSE]

> Question four. What justifies restricting a domain controller now? Answer. Evidence of domain-level abuse, like a new Domain Admin, or replication rights used by a machine that is not a domain controller.

[PAUSE]

> Question five. Your MTTD is four minutes. Why is that not enough? Answer. It only counts attacks you caught. Check dwell time, and pair it with quality metrics.

[SLIDE S19]

> Quick recap. Hunting: hypothesis, data check, time box, three outputs. Detection: code, tests, honest coverage, noise in hours. Incident response: the IC stays off the keyboard, containment is a spectrum, scope before eradication. Metrics: define them, pair them, and tune before you hire. Architecture: route by value, identity first, deny logs as tripwires.

[VISUAL: checklist ticks appear line by line.]

> Your homework. In your own authorized lab, pick one detection you trust. Run one safe, approved simulation for it. Grade the result on the verdict ladder. Then write it up with Decide, Evidence, Trade-off, Outcome. Never use production systems without written permission.

> The full guide has all twenty-four questions, with follow-up traps and checklists.

> In the next video, we turn these answers into mock interview rounds, with a panel asking the follow-ups.

[SLIDE S20]

> Sources are on screen: MITRE ATT&CK, SigmaHQ, Microsoft Sysmon and Windows audit documentation, NIST special publication eight hundred sixty-one, SANS, and CERT-In. Thanks for watching The Blue Team Files.

[VISUAL: fade to navy end card with teal logo.]
