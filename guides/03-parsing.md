# Parsing — Turning Raw Logs into Fields

> Part 3 of the SOC & SIEM Fundamentals series. Parsing comes **before** normalization (Guide 04) — always. If you normalize first, you throw away information you can never get back.

## What parsing is

A log arrives as a blob of text (or a structured record). **Parsing** is the step that cuts that blob into named fields: this part is the timestamp, this part is the source IP, this part is the username, this part is the action.

Example — a raw firewall line:

```
2026-12-06T09:14:22Z fw-edge-01 DENY TCP 203.0.113.44:51234 -> 10.0.4.20:3389 bytes=0
```

After parsing:

| Field | Value |
|---|---|
| `timestamp` | 2026-12-06T09:14:22Z |
| `device` | fw-edge-01 |
| `action` | DENY |
| `protocol` | TCP |
| `src_ip` | 203.0.113.44 |
| `src_port` | 51234 |
| `dst_ip` | 10.0.4.20 |
| `dst_port` | 3389 |
| `bytes` | 0 |

Without parsing, the SIEM can only search raw text. With parsing, it can *reason*: "show me every DENY to port 3389 from external addresses" becomes a field query instead of a fragile text search.

## Why parsing must come before normalization

Normalization (Guide 04) maps vendor-specific fields into a common model. If you normalize before parsing — or skip parsing and map raw text directly — three things break:

1. **You lose data.** A field you didn't extract can't be mapped later. The raw event may be kept, but re-parsing history is slow or impossible depending on retention.
2. **You bake in errors.** A mapping built on unparsed text breaks the moment the vendor changes a log format.
3. **Rules become vendor-locked.** Detection logic written against raw text patterns has to be rewritten per vendor; logic written against parsed, normalized fields ports cleanly.

The pipeline is always: **collect → parse → normalize → enrich → correlate** (see Guide 02).

## How parsers work

- **Key-value extraction** — logs that already carry `key=value` pairs (CEF, many appliances) parse almost for free.
- **Delimiters and positions** — CSV/TSV-style logs split on a separator; field order is fixed by the vendor's format documentation.
- **Regular expressions** — free-text logs (classic syslog, custom app logs) need patterns. Regex parsers are powerful and fragile: a vendor update that adds one word can silently break extraction.
- **Structured formats** — JSON, XML, and Windows Event Log (already fielded) need the least work; the parser mostly validates and renames.

A good parser does four things: extracts every field the source offers, converts types (an IP is an IP, a port is a number, a timestamp is a time — not strings), handles missing fields gracefully, and fails loudly when the format changes instead of silently producing empty fields.

## Timestamps: the field that breaks everything

Parsing the timestamp correctly is the single most important job:

- **Time zone:** store in UTC; display in local time. A log stamped in device-local time with no zone marker will corrupt every timeline it joins.
- **Event time vs receive time:** keep both. Event time is when it happened; receive time is when the SIEM got it. A big gap means delay — itself a detection signal.
- **Clock skew:** devices with wrong clocks produce impossible timelines (effect before cause). NTP everywhere is a detection prerequisite, not housekeeping.

## What can go wrong

| Failure | Symptom | Fix |
|---|---|---|
| Vendor changed log format | Fields suddenly empty after an upgrade | Parser versioning + parse-failure alerting |
| Wrong time zone assumed | Events appear hours early/late | Explicit zone handling; UTC storage |
| Delimiter inside a field value | Columns shift; usernames become IPs | Quoted-field-aware parsing |
| Encoding issues | Garbled usernames, broken searches | UTF-8 normalization at ingest |
| Over-truncation | Long URLs/commands cut off mid-field | Raise field-length limits for security-relevant fields |

## Parsing checklist

1. Extract **all** fields the source provides — decide what's useful later, not at ingest.
2. Convert types at parse time (IP, port, timestamp, boolean).
3. Keep the raw event alongside parsed fields for forensics.
4. Alert on parse failures; a silent parser break is a blind spot.
5. Test parsers against real samples after every vendor upgrade.

**Next:** Guide 04 — Normalization: making Windows, Linux, firewall, and cloud logs speak one language.
