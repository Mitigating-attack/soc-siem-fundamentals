# Syslog Explained

> Part 6 of the SOC & SIEM Fundamentals series — learning the job from zero.

**Syslog** is the oldest and most widely used way for computers and network devices to send log messages to a central place. It was invented in the 1980s, and it still runs a huge share of the world's logging today — firewalls, routers, switches, Linux servers, and countless appliances all speak it. If you work in a SOC, you will meet syslog in your first week. This guide explains what a syslog message actually contains, how it travels to the SIEM, and where it goes wrong.

## What syslog is

Syslog is two things at once, and keeping them apart helps:

1. **A message format** — the agreed shape of a log message: which pieces it contains and in what order.
2. **A transport** — the agreed way of sending that message across the network, usually over UDP or TCP.

A device that produces logs is called a **syslog client** (or sender). The system that receives them — a SIEM, a collector, or a dedicated log server — is the **syslog server** (or receiver). In between there are often **relays**: servers that receive messages from many devices and forward them onward, so the SIEM only has to talk to a handful of relays instead of a thousand devices.

```
  firewall ─┐
  switch ───┼──► relay ──► SIEM
  server ───┘
```

## Anatomy of a syslog message

Every syslog message has the same basic parts. Here is a modern one (RFC 5424 format, explained below):

```
<134>1 2026-11-30T10:14:02.000Z fw-edge-01 fwlogd 2231 DENY [origin ip="10.0.1.1"][meta sequenceId="4711"] Deny tcp src 203.0.113.7:51234 dst 10.0.1.5:3389
```

The header fields are space-separated, in a fixed order: PRI, version, timestamp, hostname, app-name, process ID, message ID, then structured data, then the free-text message. Any header field the sender doesn't know is written as a single dash `-` (the NILVALUE) — a parser can rely on the positions either way.

Broken down piece by piece:

| Part | Value in the example | What it means |
|---|---|---|
| **PRI** | `<134>` | The priority: a single number that encodes two things — the *facility* (what kind of system sent it) and the *severity* (how serious it is). See below. |
| **VERSION** | `1` | The syslog version. `1` means the modern RFC 5424 format. Older messages have no version field at all. |
| **TIMESTAMP** | `2026-11-30T10:14:02Z` | When the event happened, in UTC (the `Z` means UTC). |
| **HOSTNAME** | `fw-edge-01` | Which device sent it. |
| **APP-NAME** | `fwlogd` | Which program or service on the device produced the message. |
| **PROCID** | `2231` | The process ID of that program, when the sender provides one (`-` if unknown). |
| **MSGID** | `DENY` | A code identifying the type of message (`-` if unknown). |
| **STRUCTURED-DATA** | `[origin ip="10.0.1.1"][meta sequenceId="4711"]` | Extra fields in `name="value"` form, grouped into bracketed elements (`origin` and `meta` are registered element names). This is the modern format's big advantage: real fields, not just text. Inside a value, the characters `"`, `\` and `]` must be escaped with a backslash. |
| **MESSAGE** | `Deny tcp src 203.0.113.7:51234 dst 10.0.1.5:3389` | The human-readable text of the event. |

### The PRI: facility and severity in one number

The PRI is a small number in angle brackets that stores two facts at once: who sent the message (facility) and how serious it is (severity).

```
PRI = facility × 8 + severity
```

- **Facility** (0–23) says *what kind of system* sent the message: 0 is the kernel, 1 is user-level programs, 4 is security/authorization, 16–23 are "local use" slots (local0–local7) that vendors use for their own products — most firewalls and appliances send as one of these.
- **Severity** (0–7) says *how serious* it is, from 0 (Emergency — the system is unusable) to 7 (Debug — verbose detail for developers). The ones a SOC sees most are 3 (Error), 4 (Warning), 5 (Notice), and 6 (Informational).

So in our example, PRI 134 means facility 16 (local0) and severity 6 (Informational), because 16 × 8 + 6 = 134. To decode any PRI, divide by 8: the whole-number part is the facility, the remainder is the severity. Worked example: `<165>` → 165 ÷ 8 = 20 remainder 5 → facility 20 (local4), severity 5 (Notice).

| Facility | Meaning |
|---|---|
| 0 | kern (kernel) |
| 1 | user (user-level programs) |
| 3 | daemon (system daemons) |
| 4 | auth (security/authorization) |
| 10 | authpriv (private security/authorization) |
| 13 | log audit |
| 16–23 | local0–local7 (vendor slots — most firewalls and appliances use one of these) |

| Severity | Name | Meaning |
|---|---|---|
| 0 | Emergency | System is unusable |
| 1 | Alert | Action must be taken immediately |
| 2 | Critical | Critical conditions |
| 3 | Error | Error conditions |
| 4 | Warning | Warning conditions |
| 5 | Notice | Normal but significant conditions |
| 6 | Informational | Informational messages |
| 7 | Debug | Debug-level messages |

Try it: decode `<165>`, `<38>` and `<13>` before reading on. (Answers: 165 → facility 20 local4, severity 5 Notice; 38 → facility 4 auth, severity 6 Informational; 13 → facility 1 user, severity 5 Notice.)

A practical warning: severity is set by the *sender*, and vendors disagree about what counts as an Error versus Informational. Never build a detection rule that trusts severity alone — always check the message content too. Vendor tags can carry a *second* severity inside the message text: Cisco's `%ASA-4-106023` tag, for example, embeds the ASA's own severity (4, Warning — message 106023 is an ACL deny) and message number, whatever the PRI says. Map severity from one place or the other on purpose, never both by accident.

## RFC 3164 vs RFC 5424

There are two formats in the wild, and you need to recognise both:

| | RFC 3164 (the old format, 2001) | RFC 5424 (the modern format, 2009) |
|---|---|---|
| **Looks like** | `<134>Nov 30 10:14:02 fw-edge-01 fwlogd[2231]: Deny tcp src 203.0.113.7:51234 dst 10.0.1.5:3389` | `<134>1 2026-11-30T10:14:02.000Z fw-edge-01 fwlogd 2231 DENY [origin ip="10.0.1.1"] Deny tcp...` |
| **Timestamp** | No year, no timezone — `Nov 30 10:14:02` | Full timestamp with year and timezone |
| **Structured data** | None — everything is free text | `[name="value"]` fields that a parser can read reliably |
| **Version field** | None | `1`, right after the PRI |
| **Status** | Still everywhere — most devices default to it. RFC 3164 only *described* what BSD systems already did (it is Informational, not a standard), so real-world 3164 messages vary by vendor | The standard for new deployments; what you should ask vendors for. RFC 5424 replaced (obsoleted) 3164 in 2009 |

The old format's timestamp is a real trap: "Nov 30 10:14:02" has no year and no timezone, so the SIEM has to *guess* — usually by assuming the message arrived in the current year, in the SIEM's timezone. Around New Year, or across timezones, that guess is wrong, and events land in the wrong place in the timeline. When you onboard a source, asking for RFC 5424 is one of the cheapest reliability wins available.

## CEF inside syslog

Many appliances send **CEF** (Common Event Format) carried inside a syslog message. The syslog header comes first; the message body is the CEF record:

```
<134>Nov 30 10:14:02 fw-edge-01 CEF:0|Vendor|Firewall|7.2|100|Traffic Denied|5|src=203.0.113.7 dst=10.0.1.5 dpt=3389 act=blocked
```

CEF's fixed header is `CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|`, followed by `key=value` extension pairs (`src`, `dst`, `dpt`, `act`). Parsing is two-stage: strip the syslog envelope, then split the CEF header on `|` (watch for escaped `\|` inside values) and read the extension pairs. The severity digit in the CEF header (0–10) is the vendor's own scale — a third severity system in one message, beside the PRI's.

## How messages travel to the SIEM

Syslog messages are sent over the network, and there are three transports that matter:

| Transport | Port | How it works | Trade-off |
|---|---|---|---|
| **UDP** | 514 | Fire and forget. The sender puts the message in a packet and moves on — it never knows if it arrived. | Fast and light, but messages can be dropped silently, arrive out of order, or be duplicated. The traditional default, and still the most common. |
| **TCP** | 514 (by convention — 514/tcp is not an official syslog assignment; 601 and 1468 are also seen) | A connection with transport-level acknowledgements and retransmission. Messages must be framed so the receiver can find the boundaries — octet counting (RFC 6587) or newline framing. | Far fewer drops than UDP and ordered per connection, but not guaranteed delivery: messages in flight when a connection breaks can still be lost, because TCP acknowledges bytes, not processed log lines. For guaranteed delivery use RELP or a buffering agent with disk queues. |
| **TLS (encrypted syslog)** | 6514 | TCP plus encryption — the message can't be read or altered on the wire. | The right choice over untrusted networks. Needs certificates managed on both ends, which is real operational work. |

The classic setup for a network device is: the device is configured with a syslog server address and a facility, and it sends UDP messages to port 514. A collector or relay receives them, and forwards them — often over TCP or TLS — to the SIEM. Each hop is configured separately, and each hop is a place where things can break.

## Reliability and ordering trade-offs

Syslog was designed in an era when logs were a convenience, not evidence — so it makes weak promises:

- **UDP can lose messages.** On a busy network, or a busy receiver, packets are dropped. The sender never knows. For a SOC, this means the one log line that would have proved an attack can simply never arrive — and nothing will tell you it is missing. (This is why volume monitoring from [Guide 05](05-log-sources-and-integration.md) matters: a sudden drop in messages per minute is often the only clue.)
- **Messages can arrive out of order.** Two messages sent a second apart can arrive in either order, especially over UDP or through multiple relays. A SIEM that sorts purely by arrival time can reconstruct the wrong sequence of events. Good SIEMs sort by the timestamp *inside* the message — which is why correct timestamps matter so much.
- **Messages can be duplicated.** A relay that retries, or a device that sends to two servers, can produce the same event twice. Duplicate events inflate counts and can make a threshold rule ("10 failures in 5 minutes") fire on 5 real failures counted twice.
- **There is a size limit.** RFC 3164 messages must be 1,024 bytes or less; longer messages get truncated — often cutting off exactly the interesting part at the end. RFC 5424 sets no hard maximum, but only guarantees receivers accept 480 bytes (2,048 recommended; 8,192 recommended over TLS), and UDP packets are limited further by the network. Check both ends before relying on long messages.

None of this makes syslog bad — it makes it a protocol to understand rather than to trust blindly. TCP or TLS, RFC 5424, and a monitored pipeline fix most of it.

## Common pitfalls

- **Time sync.** If the sending device's clock is wrong, every timestamp it sends is wrong. All syslog senders must use NTP (Network Time Protocol) — the service that keeps clocks accurate — and the SOC should alert when a source's timestamps drift from the SIEM's clock.
- **Dropped UDP packets.** A firewall that sends thousands of messages a second over UDP will lose some. If a source's volume matters, move it to TCP.
- **Inconsistent formats.** The same device model can send different message formats after a firmware update. Parsers break silently — the events still arrive, but the fields come out empty. Watch the unparsed-events count.
- **Noisy sources.** A misconfigured device can flood the SIEM with debug-level messages, drowning real alerts and burning through the log licence. Filter at the source: send only severity 0–6, or only the message types the SOC actually uses.
- **No authentication.** Plain syslog has none — any device on the network can send messages pretending to be another device. On untrusted networks, use TLS, and restrict which addresses the collector accepts.

## Key takeaways

- Syslog is the standard way network devices and Linux systems send logs to a central receiver. It defines both the message format and the transport.
- Every message has a PRI (facility × 8 + severity), a timestamp, a hostname, a tag, and the message text. Modern RFC 5424 adds a version field and structured data; the older RFC 3164 has no year, no timezone, and no structured fields.
- Messages travel over UDP port 514 (fast, lossy), TCP port 514 by convention (more reliable than UDP, not lossless), or TLS on port 6514 (encrypted).
- Syslog's weak promises are the SOC's problem: UDP drops messages, ordering isn't guaranteed, duplicates happen, and messages can be truncated. TCP/TLS, RFC 5424, and NTP fix most of it.
- Never trust severity alone, and always monitor the pipeline — a silent gap in syslog is a blind spot an attacker can walk through.
