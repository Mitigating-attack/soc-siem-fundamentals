# What Is a SOC?

> Part 1 of the SOC & SIEM Fundamentals series — learning the job from zero.

A **SOC** — pronounced "sock" — stands for **Security Operations Centre** (sometimes called a Security Operations Center). It is the team, and the room or virtual setup, whose entire job is to watch an organisation's computers, networks, and cloud systems around the clock and respond when something looks wrong.

Think of it this way: a company installs locks, firewalls, and antivirus the way a building installs doors and alarms. But locks alone don't catch a burglar — someone has to watch the cameras, notice the alarm, and decide what to do. The SOC is that watcher. It is the team that notices the attack, works out how serious it is, and stops it before it becomes a breach.

## Why organisations need one

Attacks don't keep office hours. Automated scanners probe the internet 24 hours a day, phishing emails land at 2 a.m., and ransomware often starts on a Friday night precisely because defenders are away. A SOC exists so that *someone* is always watching.

But watching is only half the story. Most organisations generate millions of log records every day — login attempts, firewall decisions, file downloads, email deliveries. No human can read them all. The SOC's real value is **triage**: turning that noise into a short list of things that actually matter, and acting on them fast enough to limit damage.

A SOC also gives the organisation a memory. Every incident it handles makes the next one easier to spot, because the team writes down what happened, how it was caught, and how it was stopped.

## The essential work of a SOC

A SOC's day-to-day work falls into six buckets. In practice they overlap constantly — one alert can touch all six — but separating them helps you understand the job.

| Function | What it means in plain language |
|---|---|
| **Monitoring** | Watching alerts as they arrive, in real time, and deciding which ones deserve attention. |
| **Triage** | Sorting alerts quickly: real threat, false alarm, or something to watch and come back to. Triage is the SOC's most important skill — most alerts are noise. |
| **Investigation** | Digging into a suspicious alert: what happened, on which machine, to which account, and how far it spread. |
| **Containment & response** | Stopping the damage — isolating a machine, disabling an account, blocking an address — and handing over to incident response if it is serious. |
| **Threat hunting** | Actively looking for attacks that *didn't* trigger any alert, using hunches and hypotheses ("if an attacker were in our network, where would they hide?"). |
| **Tuning & improvement** | Fixing the detection itself: silencing noisy rules, writing better ones, and feeding lessons from incidents back into the system. |

Notice that tuning is a real job, not an afterthought. A SOC that never tunes its rules drowns in false alarms, and analysts stop trusting the alerts — which is how real attacks get missed.

## SOC structure and tiers

Most SOCs organise analysts into **tiers**, a ladder of experience and responsibility. The exact names vary between companies, but the shape is almost always the same:

```
            ┌─────────────────────────────┐
            │  SOC Manager                │
            │  runs the team, reports up  │
            └──────────────┬──────────────┘
                           │
   ┌───────────────┬───────┴────────┬──────────────┐
   │ Tier 1 (L1)   │  Tier 2 (L2)   │ Tier 3 (L3)  │
   │ Triage &      │  Investigation │  Hunting,    │
   │ first look    │  & response    │  forensics,  │
   │               │                │  engineering │
   └───────────────┴────────────────┴──────────────┘
```

- **Tier 1 (L1) — Triage Analyst.** The front line. L1 analysts watch the alert queue, do the first check on each alert, close false positives, and escalate the real ones. This is where most analysts start. The core skills are speed, good judgement, and knowing exactly when to escalate instead of guessing.
- **Tier 2 (L2) — Incident Analyst.** Takes the escalated cases and investigates them properly: timelines, affected systems, scope of the damage. L2 analysts contain threats, coordinate with IT teams, and write the incident record. They need deeper knowledge of operating systems, networks, and attacker techniques.
- **Tier 3 (L3) — Senior / Hunter / Engineer.** The specialists. They hunt for hidden threats, do forensic analysis (examining disk and memory evidence after an incident), build and tune detection rules, and handle the most serious incidents. Many L3 analysts also mentor L1 and L2.

SOCs also work alongside neighbouring roles that are *not* tiers, but part of the wider team:

| Role | What they do |
|---|---|
| **Threat Hunter** | Proactively searches for intruders using hypotheses, not alerts. Often an L3 function. |
| **Incident Responder** | Leads the response to serious incidents — containment, eradication, recovery, and the post-incident review. |
| **Detection Engineer** | Writes and maintains the detection rules that generate alerts in the first place. Turns attacker knowledge into working detections. |
| **SOC Manager** | Runs the operation: staffing, shifts, metrics, reporting to leadership, and deciding what the SOC will and won't cover. |
| **Threat Intelligence Analyst** | Tracks which attacker groups and techniques are active, and turns that into context the SOC can act on. |

In a small company, one person may wear several of these hats. In a large one, each is a separate job. The structure scales; the work doesn't change.

## Shifts, SLAs, and what a day looks like

A SOC never closes, so analysts work in **shifts** — typically 8 or 12 hours, covering nights, weekends, and holidays. Shift handover is a formal moment: the outgoing analyst briefs the incoming one on open cases, so nothing gets dropped between shifts.

Alerts move through a **case lifecycle** — new → in progress → escalated → closed with a reason (true positive, benign true positive, false positive, duplicate) — and an **escalation matrix** decides who gets paged for what: which severities L1 may close alone, which go to L2, and which wake the SOC manager or the on-call engineer. SOCs themselves come in three shapes: **in-house** (your own team), **MSSP** (a provider's SOC watching many customers), and **hybrid** (provider triage, in-house investigation). The tiers above exist in all three; only the employer changes.

Work is governed by **SLAs** — Service Level Agreements. An SLA is a promised response time, agreed with the business. A typical example: critical alerts must be acknowledged within 15 minutes, high-severity within 30, medium within a few hours. SLAs are why triage speed matters — the clock starts the moment an alert fires, not when someone gets around to it.

Two measurements every SOC watches:

- **MTTD — Mean Time to Detect:** how long, on average, between an attack starting and the SOC noticing it. Shorter is better.
- **MTTR — Mean Time to Respond:** how long from detection until the threat is contained. Shorter is better. (Some teams use MTTR for "recover" or "remediate" instead — always ask which one a SOC means. Related clocks: MTTA, time to acknowledge; MTTC, time to contain.)

A realistic day for an L1 analyst might look like this:

```
08:00  Shift handover — read the notes from the night shift
08:30  Work the alert queue — triage, escalate, close false positives
11:00  Investigate an escalated phishing alert with an L2 analyst
13:00  Tune a noisy rule that fired 38 times last week, mostly for nothing
15:00  Threat-hunt session — check for a technique seen in the news
17:00  Write up the day's incidents, hand over to the night shift
```

Not every day involves a dramatic incident. Most days are quiet, methodical work — and that is the point. The quiet days are what make the loud ones survivable.

> **Night Shift — an L1 analyst's first 15 minutes.** 02:14: a high-severity alert lands — "brute-force logon succeeded: `svc-backup` from 203.0.113.9" on SRV-BACKUP01. The L1 checks the alert's evidence (14 failures 02:10–02:13, success 02:13), confirms `svc-backup` never logs on from the internet, and escalates to L2 with the timeline attached. That is the whole L1 job in miniature: verify fast, enrich with context, escalate with facts. The platform guides in [Part 09](siem-platforms/README.md) work this incident minute by minute.

## Key takeaways

- A SOC is the team that watches an organisation's systems around the clock and responds when something looks wrong — the watcher, not just the locks.
- Its core work is monitoring, triage, investigation, containment, threat hunting, and tuning. Triage — deciding what matters — is the most important skill.
- Analysts are organised in tiers: L1 triages, L2 investigates, L3 hunts and engineers. Neighbouring roles include incident response, detection engineering, and threat intelligence.
- The SOC runs on shifts and SLAs, and measures itself on MTTD (time to detect) and MTTR (time to respond).
- Most SOC days are quiet and methodical. That discipline is exactly what makes the team ready when a real incident lands.
