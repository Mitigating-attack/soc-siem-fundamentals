# What Is SIEM?

> Part 2 of the SOC & SIEM Fundamentals series — learning the job from zero.

**SIEM** stands for **Security Information and Event Management** (pronounced "seem"). It is the central system a SOC uses to collect security data from everywhere in an organisation, make sense of it, and raise alerts when something looks like an attack.

If the SOC is the team watching the cameras, the SIEM is the control room itself: the screens, the recording system, and the alarm logic, all in one place. Without a SIEM, analysts would have to log into dozens of separate systems — firewalls, servers, email gateways — and check each one by hand. With a SIEM, all of that data flows into one place, in one format, where it can be searched and analysed together.

## How a SIEM works, end to end

Every event in a SIEM follows the same pipeline. Understanding this pipeline is understanding the SIEM:

```
Collect → Parse → Normalize → Enrich → Correlate → Alert → Investigate
```

1. **Collect.** Logs arrive from every connected system: servers, firewalls, laptops, cloud services. This step is purely about getting the data in — nothing is judged yet.
2. **Parse.** Each raw log line is broken into fields. A log line is just text; parsing pulls out the useful pieces — the time, the source address, the username, the action, the result. (Parsing is explained in detail below.)
3. **Normalize.** Different systems describe the same thing in different words. Normalization translates them all into one common language, so a login looks the same whether it came from Windows, Linux, or a cloud service. (Also explained below.)
4. **Enrich.** The SIEM adds context the raw log didn't have: which employee owns this account, whether this IP address is a known threat, where this laptop physically sits.
5. **Correlate.** The correlation engine looks for *patterns across many events* — not single events, but combinations that together mean an attack. A failed login is boring. Ten failed logins followed by a successful one from an unusual country is an alert.
6. **Alert.** When a correlation rule matches, the SIEM creates an alert with a severity level, and it lands in the SOC's queue.
7. **Investigate.** An analyst opens the alert, searches the stored events around it, and decides what happened — this is where the SOC's work from Part 1 begins.

## The components inside a SIEM

| Component | What it does |
|---|---|
| **Collectors / forwarders** | Small programs (agents) on servers, or a central collector box, that gather logs and send them to the SIEM. They are the SIEM's hands. |
| **Parsers** | The rules that turn raw log text into structured fields. Every log source needs its own parser, because every vendor writes logs differently. |
| **Normalization layer** | The common data model: one set of field names every source is translated into. Without it, searching across sources would be impossible. |
| **Index / storage** | Where events are stored, indexed for fast searching. Hot storage is fast and expensive (recent data); cold storage is slow and cheap (old data kept for compliance). |
| **Correlation engine** | The brain. It runs detection rules either in real time as events stream in, or on a schedule (every few minutes or hours) over recent stored events, depending on the SIEM and the rule type, and fires alerts when patterns match. |
| **Console / dashboards** | What analysts actually look at: the alert queue, search screens, dashboards, and reports. |

Some SIEMs also connect to a **SOAR** — Security Orchestration, Automation and Response. A SOAR takes an alert and runs automated actions on it, like isolating a machine or disabling an account, following a playbook. Think of the SIEM as the eyes and brain, and the SOAR as the hands that act on what it sees.

## What parsing is

**Parsing** is the step where a raw log line — a long string of text — is split into named fields a computer can search.

Take this raw Windows log line (simplified):

```
2026-11-30 10:14:02, user rizwan failed to log on to WORKSTATION-04 from 10.0.4.21
```

After parsing, the SIEM stores it as fields:

| Field | Value |
|---|---|
| `event.time` | 2026-11-30 10:14:02 |
| `user.name` | rizwan |
| `event.action` | logon |
| `event.outcome` | failure |
| `host.name` | WORKSTATION-04 |
| `src.ip` | 10.0.4.21 |

(Field names here use this series' common model from [Guide 04](04-normalization.md); your SIEM's names will differ in spelling, not in meaning.)

Parsing matters because analysts search by *field*, not by text. "Show me every failed logon for rizwan in the last hour" is a field search. Without parsing, you'd be grepping through raw text — slow, unreliable, and impossible at scale.

Parsing is also where integrations most often break. If a vendor changes its log format, or a parser is written for the wrong version, fields come out empty or wrong — and the detection rules that depend on those fields silently stop working. ([Guide 03](03-parsing.md) covers what happens then.)

## What normalization is — and why it matters

**Normalization** is the step after parsing: translating the parsed fields from every source into *one shared vocabulary*.

The problem it solves: three systems all record a login, but each calls the fields something different.

| Source | Raw field for "who logged in" | Raw field for "from where" |
|---|---|---|
| Windows | `TargetUserName` | `IpAddress` |
| Linux (sshd, auth.log) | the word after `for` in `Failed password for alice` | the address after `from` in `from 203.0.113.44` |
| Cloud audit log | `principalEmail` | `callerIp` |

After normalization, all three use the same field names — in this series' model, `user.name` and `src.ip`. Now one search, one detection rule, works across all three sources. A rule that says "alert on 10 failed logons from one source IP" catches the attacker whether they hit Windows, Linux, or the cloud.

Without normalization, you'd need a different rule for every system — and you'd miss attacks that span systems, which is exactly how real attackers operate. Normalization is what turns a pile of logs into one searchable picture of the organisation.

A related term you'll meet is **field mapping**: the table that says "this vendor's field X equals our common field Y." Writing good field mappings is unglamorous work, and it is also the work that makes everything else possible.

## Correlation rules, in plain language

A **correlation rule** (also called a detection rule) is an instruction to the SIEM: *if you see this pattern in the events, raise an alert*.

A simple one, in plain English:

> If the same source IP fails to log on 10 times within 5 minutes, and then logs on successfully — raise a high-severity alert. It looks like a password attack that worked.

The rule has parts you'll see again in [Guide 07](07-detection-rules-explained.md): which log source it watches, the conditions that must be true, a threshold (10 failures), a time window (5 minutes), and a severity. Good rules are specific enough to catch real attacks and quiet enough not to drown analysts in false alarms. Writing them well is a whole skill — and the subject of Guide 07.

> **Night Shift, walked through the pipeline.** This series follows one incident end to end: at 02:10 an external address (203.0.113.9) starts guessing the password of the service account `svc-backup` on the backup server SRV-BACKUP01 — 14 failed logons by 02:13, then a success. Collectors forward the Windows Security events; the parser extracts `user.name`, `src.ip` and the outcome; normalization makes them searchable beside every other source; the correlation rule above fires at 02:14. The four platform guides in [Part 09](siem-platforms/README.md) work this same incident in Google SecOps, QRadar, FortiSIEM and Wazuh.

## Dashboards and retention

**Dashboards** are the SIEM's summary screens: how many alerts today, which are critical, which systems are noisiest, how long alerts waited before someone looked at them. Managers use them to see the health of the operation; analysts use them to spot trends, like a sudden spike in blocked connections from one country.

**Retention** is how long events are kept. Storage costs money, and compliance rules often demand it: a common pattern is 90 days in fast "hot" storage, then a year or more in cheap "cold" storage. Retention is a trade-off — keep too little and you can't investigate an attack discovered months later; keep everything forever and the bill becomes absurd.

## What a SIEM is not

Three common confusions, cleared up:

- **A SIEM is not a firewall.** A firewall *blocks* traffic. A SIEM *watches and records* what happened, including what the firewall blocked. It detects; it doesn't prevent — except through the SOC analysts and SOAR actions it triggers.
- **A SIEM is not an EDR.** An **EDR** (Endpoint Detection and Response) is software on individual laptops and servers that watches processes and files on that one machine. A SIEM collects data from *everything*, including the EDR, and looks at the whole picture.
- **A SIEM is not a magic box.** Buying one doesn't make an organisation secure. A SIEM with no log sources connected, no rules written, and no analysts watching it is an expensive hard drive. The value is in the sources, the rules, and the people — the SIEM just gives them a place to work.

## Key takeaways

- A SIEM collects security logs from everywhere, parses them into fields, normalizes them into one common language, enriches them with context, and correlates them to raise alerts.
- **Parsing** turns raw log text into searchable fields. **Normalization** makes different systems' fields use the same names, so one rule works everywhere.
- The correlation engine is the brain: it matches patterns across many events and turns them into alerts for the SOC queue.
- Dashboards show the health of the operation; retention balances investigation needs against storage cost.
- A SIEM is not a firewall and not an EDR — it is the central place where all security data comes together to be analysed.
