# Detection Rules Explained

> Part 7 of the SOC & SIEM Fundamentals series — learning the job from zero.

A SIEM without detection rules is just expensive storage. It will faithfully collect millions of events, and nobody will ever notice the attack buried in them — because nothing is *looking*. Detection rules are the looking. This guide explains what a rule is, the kinds of rules there are, how a rule goes from an idea to a production alert, and how to keep rules from drowning the SOC in false alarms. It ends with one complete example rule, written from scratch and explained line by line.

## Why rules matter

Every attack leaves traces in logs. But traces are not alerts — a single failed login is a trace; ten failed logins followed by a success from an unusual country is an attack pattern. The difference between the two is a rule.

Rules are what turn a SIEM from a record-keeper into a detection system. They encode knowledge — "this pattern means trouble" — in a form the machine can check thousands of times a second, at 3 a.m., without getting tired. A SOC's quality is largely the quality of its rules: too few, and attacks walk past; too noisy, and analysts stop trusting alerts at all.

## Rule anatomy

Every detection rule, in every SIEM, has the same parts — the names change between products, but the shape doesn't:

| Part | What it is | Example |
|---|---|---|
| **Log source** | Which data the rule watches | Windows security logs |
| **Conditions** | What must be true for the rule to fire | 10 failed logons, then a successful logon, from the same source address |
| **Threshold** | How many times, in how long | 10 failures within 5 minutes |
| **Time window** | The period the conditions are counted over | 5 minutes |
| **Severity** | How serious the alert is when it fires | High |
| **MITRE ATT&CK mapping** | Which attacker technique this detects, in the shared MITRE ATT&CK framework | T1110.001 — Brute Force: Password Guessing |
| **Description** | In plain language: what this catches and why it matters | "Detects a password-guessing attack that succeeded" |
| **False-positive notes** | When this fires for innocent reasons, and how to tell | "Helpdesk password resets can look similar — check whether the success came from the user's usual location" |
| **Response guidance** | The first steps an analyst should take | "Check the account's recent activity; if the logon was not the user, disable the account and escalate" |

**MITRE ATT&CK** deserves a word of its own: it is a public catalogue of attacker techniques, each with an ID (like T1110.001). Mapping a rule to a technique gives everyone a shared language — an analyst in any company knows what T1110.001 means — and it lets the SOC see which techniques it can detect and which it can't. Map honestly: a rule that *might* catch a technique is not the same as one that reliably does.

## Rule types

| Type | How it works | Example | Strength / weakness |
|---|---|---|---|
| **Single-event (atomic)** | Fires on one event that is damning by itself | Security audit log cleared (Event 1102) | The simplest and most common type; only works for events with almost no innocent explanation. |
| **Threshold** | Fires when something happens more than N times in a time window | 10 failed logons in 5 minutes | Simple and reliable; misses slow, patient attackers who stay under the threshold. |
| **Correlation** | Fires when a *sequence* of events happens — A, then B, then C | Failed logons, then a success, then a new scheduled task created | Catches multi-step attacks; harder to write and test: every step, the order and the time window must all match, so a small change in one log can break the whole chain. |
| **Anomaly / behavioural** | Fires when something deviates from normal — a baseline the SIEM learned | A user who never works nights suddenly logs in at 3 a.m. from a new country | Catches things no one wrote a rule for; needs good baselines, and produces the most false positives early on. |
| **Watchlist** | Fires when an event matches a list of known-bad (or known-important) values | A login from an IP address on the threat-intelligence blocklist; a logon by a VIP account from anywhere unusual | Very precise when the list is good; useless when the list is stale. A watchlist is only as good as its maintenance. |

Most real rules are a mix: a threshold with a watchlist exception, or a correlation with an anomaly condition. The types are building blocks, not boxes.

## The rule lifecycle

A rule is not finished when it is written. It has a lifecycle, and skipping steps is how SOCs end up with hundreds of rules nobody trusts:

```
Write → Test → Tune → Deploy → Review
  ▲                              │
  └────────── lessons ───────────┘
```

1. **Write.** Start from a technique, not from a log. Pick an attacker behaviour (from MITRE ATT&CK, from a recent incident, from threat intelligence), work out what traces it leaves in *your* logs, and write the conditions to match those traces. Write the description and false-positive notes at the same time — if you can't explain what the rule catches, it isn't ready.
2. **Test.** Run the rule against old data first — a week or a month of stored events — and look at what it *would* have fired on. This is the cheapest way to find out a rule is broken: if it fires 10,000 times on history, it will fire 10,000 times in production. This is called backtesting or historical replay; most SIEMs have it under some name (for example QRadar's historical correlation and Google SecOps retrohunt — see [Part 09](siem-platforms/README.md)).
3. **Tune.** Adjust based on the test: raise the threshold, add an exception for a known-good system, narrow the log source. Tuning is not cheating — it is the work. A rule that fires only on real attacks is worth ten that fire on everything.
4. **Deploy.** Turn it on, usually in a "log only" or low-severity mode first, so the SOC can watch it for a week before it starts paging anyone. Only promote it to full alerting once the false-positive rate is acceptable.
5. **Review.** Rules rot. Attackers change techniques, systems change, log formats change. Every rule should be reviewed on a schedule — quarterly is a common rhythm — and retired if it no longer fires on anything real. A rule library that only grows is a library full of dead rules.

Treat rules like code (**detection-as-code**): keep them in version control, peer-review changes, keep test fixtures (sample logs that must fire and must not fire — this repo's `tests/wazuh/` is an example), and run the same validation in CI that you run locally (this repo runs `sigma check` on every change to `sigma/`). A rule nobody can test is a rule nobody can trust.

## False positives and tuning

A **false positive** is an alert that fires on innocent activity. Every rule has some; the question is how many the SOC can afford. A useful way to think about it:

- **Tune the threshold.** "5 failures" fires on everyone who mistypes a password. "10 failures in 5 minutes" fires mostly on attacks. The right number comes from testing against real data, not from guessing.
- **Add exceptions for known-good behaviour.** The vulnerability scanner logs in 500 times a night — that's its job. Excluding its address from the rule removes hundreds of false positives without weakening the detection.
- **Use context, not just counts.** "10 failures then a success" is stronger than "10 failures" alone, because the success is what makes it an attack rather than a forgotten password.
- **Baseline before you alert.** An anomaly rule needs to know what "normal" looks like for *this* user, *this* system. A new employee's first week will look anomalous — that is expected, and the rule should know it.
- **Measure, don't feel.** Track each rule's alert count and its **precision** — what fraction of its alerts were real (true positives ÷ all alerts). SOCs often loosely call this the "true-positive rate"; strictly, TPR/recall is the fraction of real attacks the rule caught, which is harder to measure because you rarely know what you missed. A rule with 200 alerts and 1 real incident is a tuning candidate; a rule with 0 alerts in a year is either perfectly tuned or completely broken — find out which.

> **Worked example — tuning 38 alerts down to 3.** A brute-force rule ("10 failed logons in 5 minutes") fired **38** times in a week; **3** were real (precision 3/38 ≈ 8%). Reading the 35 false alarms showed two noise sources: the `svc-backup` service account retrying an expired password from the backup VLAN, and jump-host retries by admins. Fixes, in order: (1) require a *success* after the failures — guessing that never works is noise, guessing that works is an incident; (2) exclude `svc-backup` *only* when the source is the backup VLAN, with a named owner and an expiry date on the exception; (3) raise the threshold carefully, 10 → 12, not 20 — Night Shift's 14 failures must still fire. Result: **3 alerts, all real**. Then prove the tuning didn't break detection: replay the known-positive (the Night Shift sequence — 14 failures, then a success) and confirm the rule still fires.

One hard truth: a SOC that tolerates noisy rules trains its analysts to ignore alerts. Tuning is not housekeeping. It is the difference between a SOC that catches attacks and one that scrolls past them.

## Example rule, explained line by line

Here is one complete, original rule in a plain pseudo-Sigma style — a generic, vendor-neutral way of writing a detection, readable in any SIEM. It detects a password-guessing attack that *succeeds*: many failed logons followed by a successful one from the same source. (Field names differ between SIEMs — adapt them to your own normalized fields, as covered in [Guide 04](04-normalization.md).)

```yaml
title: Multiple Failed Logons Followed by a Successful Logon
description: >
  Detects a possible password-guessing attack that succeeded.
  An attacker tries many passwords against one account; when one
  works, they log in. The successful logon after a burst of
  failures is the signal — failures alone could be a mistyped
  password, but failures plus a success from the same source
  is the pattern of an attack that worked.
logsource:
  product: windows
  service: security
detection:
  selection_failures:
    EventID: 4625            # Windows: a logon attempt failed
  selection_success:
    EventID: 4624            # Windows: a logon succeeded
  condition: >
    10 failures for the same user.name from one src.ip
    within 5 minutes, followed by a success for that
    user.name from that src.ip within 10 minutes
severity: high
mitre_attack:
  - T1110.001               # Brute Force: Password Guessing
falsepositives:
  - A user mistyping a password repeatedly, then remembering it
  - A helpdesk technician resetting a password and testing it
  - A service account with a changed password retrying old credentials
tuning_notes:
  - Raise the failure count if the environment has many
    shared workstations (more innocent mistyping).
  - Exclude the vulnerability scanner's address and the
    password-reset tool's service account.
  - If the success comes from the user's usual location and
    device, lower the severity; if it comes from a new
    country, escalate immediately.
response:
  - Check whether the logon was the real user (usual device, usual hours).
  - If not: disable the account, force a password reset, and escalate.
  - Look for what happened after the logon — new processes,
    new scheduled tasks, data access — to scope the incident.
```

> **This is pseudo-Sigma for teaching, not runnable Sigma.** Real Sigma uses `level:` for severity (not `severity:`), puts ATT&CK in `tags: [attack.t1110.001]`, and expresses "failures then success" as a separate **correlation rule** (`correlation: type: temporal_ordered`). The real, validated version of this exact rule is [`sigma/windows/win_brute_force_logon_succeeded.yml`](../sigma/windows/win_brute_force_logon_succeeded.yml) — compare the two.

**Line by line:**

- **`title` and `description`** — written for the analyst who will read the alert at 3 a.m. The description explains *why this pattern is suspicious*, not just what it matches. That sentence is the most important line in the rule.
- **`logsource`** — says which data this rule needs: Windows security logs. If those logs aren't onboarded ([Guide 05](05-log-sources-and-integration.md)), the rule can never fire — this is how a rule documents its own dependency.
- **`EventID: 4625` / `EventID: 4624`** — Windows event IDs: 4625 is a failed logon, 4624 is a successful one. The rule doesn't guess at text; it matches exact, structured fields produced by parsing.
- **`condition`** — the heart of the rule. Note it is a *sequence*, not just a count: failures *then* a success, from the *same* source address, for the *same* username, inside a time window. Each qualifier exists to cut false positives: without "same source", you'd alert on unrelated failures; without the success, you'd alert on every forgotten password.
- **`severity: high`** — because a *successful* guessing attack means the attacker is inside. The same rule with no success would be medium at best.
- **`mitre_attack: T1110.001`** — the honest mapping: this detects password guessing. It does *not* claim to detect credential stuffing (a different technique, T1110.004) — precision in mapping matters.
- **`falsepositives`** — written *before* deployment, from thinking about innocent behaviour. An analyst reading these can clear an alert in seconds instead of investigating a mistyped password for an hour.
- **`tuning_notes`** — the rule's maintenance manual: what to change when it is noisy, and what context changes the severity. Rules without tuning notes are abandoned rules.
- **`response`** — the first three steps for the analyst. A rule that only alerts, without saying what to do next, leaves the hardest part to a tired person at 3 a.m.

## Key takeaways

- A SIEM without rules is just storage. Rules encode "this pattern means trouble" in a form the machine can check constantly.
- Every rule has the same anatomy: log source, conditions, threshold, time window, severity, MITRE mapping, description, false-positive notes, and response guidance.
- The main rule types are threshold, correlation, anomaly/behavioural, and watchlist — most real rules combine them.
- Rules have a lifecycle: write, test, tune, deploy, review. Testing against old data and tuning before full deployment are what separate trusted rules from noisy ones.
- False positives are managed, not eliminated: thresholds from real data, exceptions for known-good behaviour, context in the conditions, and measuring each rule's true-positive rate.
- The example rule shows the pattern that matters most: a *sequence* (failures, then a success, same source, same user) is far stronger evidence than any single event.
