# Log Sources and Integration

> Part 5 of the SOC & SIEM Fundamentals series — learning the job from zero.

A SIEM is only as good as the data flowing into it. Connect no log sources and it sees nothing; connect the right ones and it can spot an attacker moving from a phishing email to a stolen password to a server. This guide covers the most common log sources, the different ways they get into a SIEM, and what actually happens — step by step — after a source is connected.

## Why log sources matter

Every system in an organisation leaves a trail: who logged in, what they opened, what was blocked, what failed. Individually, each trail is a small fact. Together, they are the story of what happened. An attacker who phishes a password, logs in from a new country, and downloads the customer database leaves traces in *three different systems* — email, identity, and the database. Only a SIEM that collects all three can join those traces into one alert.

The practical rule: **if a system can tell you about an attack, it should be a log source.** The skill is choosing which ones first, because no team onboards everything on day one.

## The most common log sources

| Log source | What it tells you | Why the SOC cares |
|---|---|---|
| **Windows Event Logs** | Logons (success and failure), process starts, account changes, service installs | Most corporate laptops and servers run Windows. Logons and process activity are the backbone of almost every investigation. |
| **Linux logs (syslog, auditd)** | Logons, sudo use, file access, system calls | Servers and cloud machines mostly run Linux, and many appliances run Linux-based or vendor-specific systems that log via syslog. `auditd` records fine-grained system activity; syslog carries the general stream. |
| **Firewalls** | Which connections were allowed or blocked, between which addresses, on which ports | Shows the network boundary: who talked to whom, and what was stopped. The first place to look for unusual outbound traffic. |
| **WAF (Web Application Firewall)** | Blocked web attacks — SQL injection, cross-site scripting, bots | The WAF sits in front of web applications, so its logs show attacks aimed at the company's websites and APIs. |
| **EDR (Endpoint Detection and Response)** | Process trees, file changes, network connections on each laptop and server | The richest single source. An EDR agent sees what actually ran on the machine, not just what the network saw. |
| **IDS/IPS (Intrusion Detection/Prevention System)** | Network traffic matched against known attack signatures | Catches known-bad patterns in network traffic — exploit attempts, scanning, command-and-control traffic. |
| **Active Directory / Entra ID** | Account logons, group changes, new accounts, privilege grants | Identity is the attacker's favourite target. Changes to accounts and groups are often the first sign of a takeover. |
| **DNS logs** | Which domain names were looked up, by which machine | Attackers need DNS to reach their servers. Lookups of strange or newly-created domains are a classic early warning. |
| **Web proxy** | Which websites users visited, what was downloaded | Shows browsing and downloads, including malware fetched from the internet and data sent to suspicious sites. |
| **Email gateway** | Incoming mail, blocked spam and phishing, attachments, links clicked | Email is still the most common way attacks begin. Gateway logs show what arrived, what was blocked, and what got through. |
| **Cloud audit logs** | Who did what in AWS, Azure, or Google Cloud — logins, resource changes, permission grants | Cloud control planes are where the keys to the kingdom live. An attacker with cloud admin access can do enormous damage. |

A note on priorities: for a new SOC, the usual first five are Windows logs, firewall, Active Directory/Entra ID, EDR, and email gateway. Those five cover identity, endpoints, network, and the most common attack entry point.

## How log sources get into a SIEM

There are five main methods. Most organisations use several, because different systems support different ones.

| Method | How it works | Best for | Watch out for |
|---|---|---|---|
| **Agent-based** | A small program (an agent) is installed on the source system. It reads the logs locally and forwards them to the SIEM. | Windows and Linux servers, laptops — anywhere you can install software. | Agents need installing, updating, and monitoring. If the agent dies, the logs stop silently. |
| **Agentless syslog forwarding** | The source system is configured to send its logs over the network to the SIEM (or a collector) using the syslog protocol. Nothing is installed on the source. | Firewalls, switches, routers, and appliances that can't run agents. | Relies on the network and on the syslog protocol's quirks — see [Guide 06](06-syslog.md). |
| **API polling** | The SIEM regularly asks the source's API (a web interface for machines) for new events — "give me everything since last time." | Cloud services (Entra ID, Google Cloud), email gateways, and modern SaaS tools. AWS CloudTrail usually arrives differently — written to S3 with SQS notifications, a file-pull variant. | Needs credentials stored safely, and polling delays mean events arrive minutes late, not instantly. |
| **Streaming / message bus** | The source publishes events to a queue (Azure Event Hubs, Google Pub/Sub, AWS Kinesis) and the SIEM subscribes; HTTP push endpoints (webhooks, HEC-style receivers) are the same idea without the queue. | High-volume cloud logs (Entra/Azure, GCP) and any source that can push structured events. | Near real time, but the queue itself needs monitoring — a stalled subscription looks exactly like a quiet source. |
| **File / log pull** | The SIEM fetches log files from a shared location — an SFTP server, a file share, or cloud storage — on a schedule. | Legacy systems, batch exports, and vendors that only produce files. | The slowest method. Files can arrive late, duplicated, or not at all if the export job fails. |

Two terms you'll hear constantly: **push** and **pull**. In agent-based and syslog forwarding, the source *pushes* logs to the SIEM as they happen. In API polling and file pull, the SIEM *pulls* them on a schedule. Push is faster; pull is more common with cloud services.

## What happens after a source is integrated

Connecting a log source is not one step — it is a small project. Here is what happens, in order, in most SIEMs:

1. **Connection.** The transport is set up: the agent is installed, or the syslog forwarding rule is configured, or the API credentials are entered. The SIEM confirms it is receiving *something*.
2. **Parsing.** The SIEM applies (or the team writes) a parser for this source's log format. Raw lines become fields. If no parser exists for this source, this is where the work starts.
3. **Normalization and field mapping.** The parsed fields are mapped onto the SIEM's common model — the parsed field `src_ip` becomes the common-model field `src.ip`, and so on. This is what lets one detection rule work across sources.
4. **Enrichment.** The SIEM starts adding context: resolving IP addresses to hostnames, tagging events with asset owners from the asset list, marking known-bad addresses from threat intelligence.
5. **Indexing.** Events are written to storage and indexed, so analysts can search them. At this point the data is visible in the console and usable in investigations.
6. **Correlation coverage.** Now the important question: which existing detection rules can use this new data? A rule that looks for "10 failed logons then a success" is useless for a source that doesn't send logon events. The team checks which rules light up, and writes new ones for the gaps the source was meant to close.
7. **Health monitoring.** The integration is put on a watch list: is the source still sending? How many events per minute — has the volume suddenly dropped to zero (a broken agent) or spiked tenfold (a misconfiguration flooding the SIEM)? Volume alerts on the *log pipeline itself* are how a SOC notices a blind spot before an attacker does. Worked example: the edge firewall normally sends ~1,200 events per second; at 02:05 the rate falls to 0 and stays there; the pipeline alert fires at 02:20 (15 minutes of silence against baseline) — the same detection as rule SOC-FW-012 in the firewall pack, applied to the pipeline itself.

A source is only "done" when all seven steps work — not when the first event arrives. Step 1 without step 6 is a log source that fills up storage and detects nothing.

## What breaks when parsing fails

Parsing failures are the most common integration problem, and they fail quietly — which is what makes them dangerous:

- **The vendor changes its log format.** A firewall firmware update renames a field. The parser no longer matches, fields come out empty, and the rules depending on them stop firing. Nothing alerts the SOC, because the events are still arriving — they're just empty.
- **The wrong parser is applied.** Two products from the same vendor can write very different logs. Applying the wrong parser produces garbage fields that look plausible until someone checks.
- **Timestamps are wrong.** If a source's clock is off, or its timezone is misconfigured, its events land in the wrong place in the timeline. An investigation that says "the attacker logged in at 10:00" is useless if the real time was 09:00.
- **Volume overwhelms the pipeline.** A chatty source (a misconfigured debug log, a DNS server in a storm) can flood the SIEM, delaying everything else or hitting the licence's daily limit — after which the SIEM may stop accepting data.

The defence is boring but effective: test parsing with real events before declaring a source live, watch the "unparsed events" count, and alert on volume drops. A SIEM that reports its own blind spots is worth far more than one that silently goes blind.

## Key takeaways

- A SIEM's value comes from its log sources. The first five most organisations onboard are Windows logs, firewall, Active Directory/Entra ID, EDR, and email gateway.
- Logs reach the SIEM four ways: agent-based, agentless syslog forwarding, API polling, and file pull. Push methods are faster; pull methods are common with cloud services.
- Integration is seven steps — connection, parsing, normalization, enrichment, indexing, correlation coverage, and health monitoring. A source isn't done until detection rules can actually use it.
- Parsing failures are the most common silent failure: events keep arriving but with empty or wrong fields, and rules stop firing without anyone noticing. Monitor unparsed events and log volume, not just connectivity.
