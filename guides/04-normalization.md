# Normalization — One Common Event Model

> Part 4 of the SOC & SIEM Fundamentals series. Parsing (Guide 03) cuts logs into fields. Normalization gives those fields **one shared meaning** across every vendor, so a single rule can watch Windows, Linux, firewalls, and cloud at once.

## The problem normalization solves

Every vendor names the same thing differently:

| Concept | Windows | Linux (auth.log) | Firewall | Cloud identity provider |
|---|---|---|---|---|
| Who acted | `TargetUserName` | user in message text | `user=` | `userPrincipalName` |
| From where | `IpAddress` | `from 203.0.113.44` | `src=` | `ipAddress` |
| Did it work? | Event 4624 vs 4625 | "Accepted"/"Failed" | `action=allow/deny` | `status.errorCode` — 0 means success; any other number (for example 50126, wrong password) means failure |

Without normalization, "find failed logons" is four different searches. With normalization, it is one: `event.action = logon AND event.outcome = failure`.

## The common event model (vendor-neutral)

This series uses its own generic common event model — the field names below are this series', and they resemble Elastic ECS and OCSF without being identical to either. Every SIEM also has a built-in schema, and open standards (ECS, OCSF) exist alongside them; each is a dialect of the same idea. Learn the idea once, translate per platform — [Guide 08](08-analytical-rules-and-use-cases.md) has the per-platform names.

Core field groups:

| Group | Fields | Notes |
|---|---|---|
| **Time** | `event.time`, `event.received_time` | UTC; keep both (Guide 03) |
| **Actor** | `user.name`, `user.domain`, `user.id` | The account that acted |
| **Source / destination** | `src.ip`, `src.port`, `dst.ip`, `dst.port` | Network endpoints |
| **Host** | `host.name`, `host.ip` | Where the event happened |
| **Action** | `event.action` (logon, process_start, file_write, network_connect…) | A controlled vocabulary — the heart of normalization |
| **Outcome** | `event.outcome` (success / failure / unknown) | Never leave implicit |
| **Object** | `process.name`, `file.path`, `url.full`, `dns.question` | What was acted on |
| **Severity** | `event.severity` | Vendor severity mapped to one scale |

Two rules make a model work:

1. **Controlled vocabularies.** `event.action` takes values from a fixed list. "login", "logon", "auth", "sign-in" all become `logon`. Free-text actions defeat correlation.
2. **Keep the original.** Normalization adds common fields; it never deletes vendor fields. The original `EventID`, vendor action code, and raw message stay available for deep investigation.

## Mapping example: failed logon, four sources

| Source | Raw signal | Normalized |
|---|---|---|
| Windows | Event 4625 | `event.action=logon`, `event.outcome=failure`, `user.name=…`, `src.ip=…` |
| Linux SSH | `Failed password for …` | same |
| Entra ID | sign-in log, errorCode 50126 (invalid credentials) | same |
| VPN gateway | `auth failure user=…` | same |

One rule now catches password spraying across all four (see the Windows and Entra ID rule packs).

The Windows raw material for that mapping — a real 4625's key fields:

```
EventID 4625  TargetUserName=svc-backup  LogonType=3  IpAddress=203.0.113.9
Status=0xC000006D  SubStatus=0xC000006A  WorkstationName=SRV-BACKUP01
```

`LogonType=3` (Network) on a failed RDP attempt is the Network Level Authentication signature: credentials are checked before a session exists, so failures log as type 3 while a successful RDP session logs 4624 type 10. `SubStatus 0xC000006A` means wrong password for a real account (`0xC0000064` = user does not exist — the spraying tell). Normalized: `event.action=logon`, `event.outcome=failure`, `user.name=svc-backup`, `src.ip=203.0.113.9`, `host.name=SRV-BACKUP01`.

One gap to know about: the table shows the *member-server* view of a failed domain logon (4625). The domain controller sees the same attempt differently — Kerberos pre-authentication failures as event **4771**, NTLM validation as **4776**. A spray rule built only on 4625 can miss domain-wide guessing; the [Authentication section](authentication/README.md) (Part 25) and the Active Directory pack (SOC-AD-011) cover the DC side.

## Enrichment: normalization's partner

After mapping, the SIEM adds context the log didn't carry: asset owner and criticality for `dst.ip`, user department and privilege tier for `user.name`, geolocation for external IPs, threat-intelligence matches. Enrichment is what turns "failed logons from 203.0.113.44" into "failed logons against a domain admin, from a known scanner, at 3 AM" — the difference between an alert and a verdict.

Enrichment can happen **at ingest** (context is stamped onto the event as it is stored — fast to search, but frozen: if the asset owner changes next month, last month's events still show the old owner) or **at query time** (context is looked up when you search — always current, but slower and dependent on the lookup source being up). Most SIEMs mix both. Either way, stale enrichment misleads quietly: an out-of-date asset list turns a critical server into "unknown host" in every alert that mentions it.

## Common mistakes

- **Normalizing before parsing** — mapping raw text instead of extracted fields (Guide 03 explains why this fails).
- **Over-normalizing** — collapsing distinct vendor actions into one vague value and losing the detail a rule needed. Map to the common model *and* keep the vendor original.
- **Inconsistent vocabularies per source** — if Windows says `logon` and Linux says `login`, correlation silently misses. One dictionary, enforced.
- **Dropping "unknown" outcomes** — an event whose outcome can't be determined is still data; label it `unknown`, don't discard it.

## Normalization checklist

1. Parse first, normalize second — never the reverse.
2. One controlled vocabulary for actions and outcomes.
3. Preserve every vendor-original field beside the normalized ones.
4. Enrich with asset, identity, and threat context — at ingest, at query time, or both, knowing which one your SIEM does.
5. Write rules against normalized fields; drop to vendor fields only for investigation.

**Next:** Guide 05 — Log Sources & Integration: where events come from and how they reach the SIEM.
