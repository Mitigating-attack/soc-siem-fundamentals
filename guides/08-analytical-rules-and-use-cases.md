# Analytical Rules and Use Cases

> Part 6 of the SOC & SIEM Fundamentals series — learning the job from zero.

By now you know what a SOC does, what a SIEM is, how logs get in, and what syslog is. This guide ties it together: how the SOC decides *what to detect*, how that decision becomes a working rule, and why the same idea wears different names on different platforms. It also covers the two questions every beginner asks once they start writing rules: what ships with the product versus what do I write myself — and how do I stop my rules from crying wolf?

## What is a use case? What is an analytical rule?

A **use case** is a detection idea written in plain language, before any technology is involved. It answers three questions: *what attacker behaviour are we trying to catch, what data would show it, and what should happen when we see it?* Example use case: "Detect a password-guessing attack that succeeds against any account."

An **analytical rule** is that use case turned into something a SIEM can run: the exact log sources, the exact fields, the exact conditions and thresholds, the severity, and the response steps. One use case usually becomes one rule — but a big use case (say, "detect ransomware") becomes several rules, each catching one stage of the attack.

Think of it as recipe versus cooking: the use case is the recipe card, the analytical rule is the dish in the pan. The use case is also what gets reviewed and approved by humans; the rule is what gets tested and deployed by the SIEM.

## From use case to detection rule

A use case becomes a rule in five steps:

```
Use case → Data check → Rule logic → Test → Deploy & review
```

1. **Write the use case.** Name the attacker behaviour (ideally with its MITRE ATT&CK technique), describe what it looks like in logs, and state what a successful detection should trigger.
2. **Data check.** Ask: do we actually collect the logs this needs? A rule for Kerberos attacks is useless if Kerberos events never reach the SIEM. If the data is missing, the first job is onboarding the log source (Part 3), not writing the rule.
3. **Rule logic.** Translate the behaviour into conditions, thresholds, and time windows, using the platform's query language. This is where the same use case starts to look different on each platform — see the naming table below.
4. **Test.** Run the rule against historical data and check what it would have fired on (Part 5 covers this lifecycle in detail).
5. **Deploy & review.** Switch it on, watch it, tune it, and review it on a schedule. A rule is never "done".

## What each platform calls them — and how the concepts map

The same idea — "a detection that runs over security data and raises an alert" — has a different name on every platform. The table below is the translation sheet. The *concept* is identical; only the vocabulary, the query language, and the packaging differ.

| Concept | IBM QRadar | Google SecOps | Microsoft Sentinel | Splunk |
|---|---|---|---|---|
| The detection itself | **Rule** | **Detection rule** (written in YARA-L) | **Analytics rule** | **Correlation search** (or saved search) |
| The query language | AQL (Ariel Query Language) | YARA-L 2.0 | KQL (Kusto Query Language) | SPL (Search Processing Language) |
| Reusable logic pieces | **Building blocks** — saved searches and tests shared between rules | Rule *meta* and reference lists; outcomes and variables inside YARA-L | **Watchlists**, functions, and hunting queries reused across rules | Macros, lookups, and event types |
| What fires when a rule matches | An **offense** — QRadar groups related events into one offense with a magnitude score (severity × credibility × relevance) | A **detection** (alert) in the SecOps console | An **incident** — Sentinel groups related alerts into one incident | A **notable event** in Enterprise Security |
| Out-of-the-box content | Rules shipped with QRadar, plus content packs from IBM | **Curated rules** maintained by Google's threat research team | **Analytics rule templates** from Microsoft and the community | Content packs in Splunk Enterprise Security |
| The common data model | DSM (Device Support Module) parsing + normalized fields | UDM (Unified Data Model) | ASIM (Advanced SIEM Information Model) / normalized tables | CIM (Common Information Model) |

Two things to take from this table. First, **the logic is portable even when the syntax isn't**: "10 failed logons then a success from one source" is the same detection in AQL, YARA-L, KQL, and SPL — only the spelling changes. That is why the rule packs in this series (Parts 7–14) describe detections in platform-neutral language and note the query language per platform, instead of locking you into one product.

Second, **vendor-neutral formats exist**: **Sigma** is an open, generic format for writing a detection once (as a YAML file with a log source, detection logic, and condition) and converting it to any platform's language with a converter. It doesn't solve everything — field mappings and enrichment still differ — but it means the *idea* of a rule can outlive any single SIEM.

> **Note — check the current status:** IBM announced the retirement of its QRadar SaaS offerings (QRadar on Cloud and the cloud-native Suite) in 2026; on-premises QRadar products were explicitly excluded from that announcement. Vendor roadmaps change — verify the current status of any QRadar deployment you plan content around before investing heavily in platform-specific material.

## Default (out-of-the-box) rules vs custom rules

Every SIEM ships with detection content. Understanding the split matters, because beginners often assume they must write everything — or, worse, assume the defaults are enough.

**Default rules** (also called out-of-the-box, built-in, or curated rules) are the detections the vendor maintains: common attacks, known malware behaviour, and compliance checks. Their strengths: they work on day one, they are tested by the vendor, and they are updated when attackers change tactics. Their limits: they are generic — written for every customer, tuned for none — and they only cover what the vendor chose to cover. They also assume your log sources are onboarded in the standard way; if your field mapping differs, a default rule can silently miss.

**Custom rules** are the ones your SOC writes for itself. You write them when: the default rules don't cover a technique you care about; your environment has something unusual (a custom application, a specific VPN setup); you need a detection tuned to *your* baselines; or an incident taught you something the vendor's rules don't know yet. Custom rules are where a SOC's real expertise lives — but they are also where its maintenance burden lives, because every custom rule is yours to test, tune, and review forever.

A healthy SOC runs both: defaults as the foundation, customs as the differentiator. A common ratio is 70–80% default coverage with 20–30% custom rules aimed at the organisation's specific risks. If your rule library is 100% custom, you're reinventing the wheel; if it's 100% default, you're defending a generic company that doesn't exist.

## Why rules are important

This was covered in Part 5, but it bears repeating in one place, because it is the reason this whole series exists:

- **Without rules, a SIEM is storage.** Logs pile up, nobody looks, attacks pass unnoticed.
- **Rules are the organisation's memory.** Every rule encodes something the SOC has learned: a technique seen in an incident, a pattern from threat intelligence, a lesson from a red-team exercise. When an analyst leaves, their rules stay.
- **Rules make detection consistent.** A machine checks the same pattern the same way at 3 a.m. as at 3 p.m. Humans get tired; rules don't.
- **Rules create the metrics that justify the SOC.** Coverage ("which MITRE techniques can we detect?"), alert volume, true-positive rate — all of it flows from the rule library. A SOC that can't describe its detection coverage can't describe its value.

## Fine-tuning: what it is and how it works

**Fine-tuning** is the ongoing work of making rules more accurate: fewer false alarms, fewer missed attacks. It is not a one-time task — it is a permanent part of running a SOC. The main levers:

| Tuning lever | What it means | Example |
|---|---|---|
| **Thresholds** | Change the count or the time window that triggers the rule | "10 failures in 5 minutes" becomes "20 failures in 10 minutes" after testing shows 10 is too noisy |
| **Exclusions** | Remove known-good sources from the rule | Exclude the vulnerability scanner's address and the password-reset tool's service account |
| **Baselining** | Learn what is normal for *this* environment before alerting on deviations | The backup service logs in 200 times a night — that is its baseline, not an attack |
| **Context conditions** | Add a condition that separates attacks from innocent behaviour | Require the successful logon to come from an unusual location, not just any success |
| **Severity adjustment** | Change how loudly the rule alerts, not whether it fires | A noisy rule drops from High to Low while it is being tuned, so it still records but doesn't page anyone |
| **Suppression / aggregation** | Group repeat alerts into one, or silence a rule for a known window | One alert per source IP per hour instead of one per event; silence during a planned penetration test |
| **Retirement** | Delete rules that no longer detect anything real | A rule for an old malware family that hasn't been seen in a year is retired, not kept "just in case" |

The **tuning lifecycle** runs in a loop: deploy → measure (alert count, true-positive rate) → adjust → measure again. Two numbers drive it: **alert volume** (how many times the rule fired) and **true-positive rate** (what fraction of those alerts were real). A rule with 200 alerts and 1 real incident is a tuning candidate. A rule with 0 alerts in a year is either perfectly tuned or completely broken — find out which. And a rule that fires only on real attacks is worth ten that fire on everything.

One last principle, the one that separates good detection engineers from busy ones: **tune the rule, not the analyst.** If analysts are ignoring an alert, the fix is almost always in the rule — its threshold, its exclusions, its context — not in telling people to "pay more attention."

## Key takeaways

- A **use case** is a detection idea in plain language; an **analytical rule** is that idea implemented in a SIEM's query language. One use case can become several rules.
- The concept is the same on every platform, but the names differ: QRadar calls them **rules** (firing into **offenses**), SecOps calls them **detection rules** in YARA-L, Sentinel calls them **analytics rules** in KQL, Splunk calls them **correlation searches** in SPL. Sigma is the vendor-neutral format that lets one rule convert to many platforms.
- **Default rules** are the vendor's foundation — good on day one, generic by design. **Custom rules** are the SOC's own expertise, written for its specific risks. A healthy library is mostly default with a focused custom layer.
- Rules matter because they are the SIEM's memory, its consistency, and the source of the metrics that prove the SOC's value.
- **Fine-tuning** — thresholds, exclusions, baselining, context, severity, suppression, retirement — is permanent work, driven by measuring alert volume and true-positive rate. Tune the rule, not the analyst.
