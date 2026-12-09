"""Deck 00 — Four SIEMs, One Job: SIEM Platforms Overview & Comparison.

Outline: presentations/DESIGN.md §2 (Deck 00). All numbers, tables and
code excerpts are pulled from the guides at build time (extract.py);
speaker notes end with the source file + section.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
import theme as T
import extract as X

SHORT = "00 · SIEM Platforms Overview"
TOTAL = 27
SEC_README = "guides/siem-platforms/README.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"
SECOPS = "guides/siem-platforms/google-secops.md"
QRADAR = "guides/siem-platforms/ibm-qradar.md"
FORTI = "guides/siem-platforms/fortisiem.md"
WAZUH = "guides/siem-platforms/wazuh.md"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "00", "Four SIEMs, One Job",
                  "SIEM Platforms Overview & Comparison — Google SecOps · IBM QRadar · FortiSIEM · Wazuh",
                  "Welcome. This deck opens a series that teaches one job — security monitoring — through four platforms. The stance throughout is describe, don't rank: each platform gets the same fifteen headings, the same three detections, and the same worked incident, so differences you see are real differences in design, not differences in how we described them. Students, career-switchers and hiring managers can all start here.",
                  f"{SEC_README} (section intro)")
    n = 1  # title slide is slide 1

    # 2 — One template, four platforms
    s = T.content_slide(prs, "One template, four platforms", SHORT, nxt(), TOTAL,
        "Comparability is the design goal of the whole section. Every platform guide answers the same fifteen questions in the same order, works the same three detections, and investigates the same incident. When you switch tools — or interview across them — you are translating vocabulary, not relearning the job. Keep that sentence in mind: the detection is the idea; the query is just spelling.",
        f"{SEC_README} (intro)")
    T.quote(s, "The detection is the idea; the query is just spelling.", T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W)
    T.card_grid(s, [
        ("15 shared headings", "Architecture, licensing, integration, parsing, detection, correlation, TI, UEBA, hunting, dashboards, SOAR, investigation, roadmap, pitfalls, migration."),
        ("3 shared detections", "U1 brute force → success · U2 shadow-copy deletion · U3 threat-intel indicator match — worked in all four dialects."),
        ("1 shared incident", "“Night Shift”: one brute-forced service account, investigated end-to-end in each tool with identical facts."),
    ], cols=3, y=T.CONTENT_Y + 1.75, h=3.1)

    # 3 — Repo by the numbers
    s = T.content_slide(prs, "The repo by the numbers", SHORT, nxt(), TOTAL,
        "Four numbers frame everything that follows. The 137 detections are platform-neutral ideas, explained once. The 44 platform implementations are translations of those ideas into YARA-L, QRadar, FortiSIEM and Wazuh dialects, and we count them separately on purpose: adding them together would inflate the headline without adding a single new idea. The Sigma pack is machine-checked: twenty files, zero errors, zero issues.",
        "RULES_INDEX.md (header) + sigma/README.md")
    T.metric_cards(s, [
        ("137", "explained detections", "across 10 platform-neutral packs"),
        ("44", "platform implementations", "YARA-L 14 · QRadar 10 · FortiSIEM 10 · Wazuh 10"),
        ("20", "Sigma files", "sigma check: 0 errors, 0 issues"),
        ("4", "platforms", "one template, one incident"),
    ], y=T.CONTENT_Y + 0.7)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.5, T.CONTENT_W, 1.2,
            "Implementations are counted separately: translations, not new detections. Every rule has a stable, citable ID (e.g. SOC-WIN-007) in RULES_INDEX.md.",
            size=18, color=T.MUTED)

    # 4 — What every SIEM does
    s = T.content_slide(prs, "What every SIEM does", SHORT, nxt(), TOTAL,
        "Strip away the branding and every SIEM runs the same seven-step pipeline: collect events, parse them into fields, normalize those fields into a model, enrich with context like asset criticality and threat intelligence, correlate against detection rules, alert a human or a playbook, and support the investigation that follows. Platforms differ in where they bend this pipeline — strict models versus loose fields, cases versus offenses — not in whether the steps exist.",
        f"{COMMON} §Summary + §A–§E")
    T.flow(s, ["Collect", "Parse", "Normalize", "Enrich", "Correlate", "Alert", "Investigate"],
           y=T.CONTENT_Y + 1.15, alt="The seven-step SIEM pipeline")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.3, T.CONTENT_W, 1.6,
            "Four platforms, one job: get trustworthy data in, map it into a model you can reason about, run detections through a disciplined lifecycle, prove coverage honestly, and measure the operation.",
            size=19)

    # 5 — Four ways data arrives
    headers, rows = X.md_table(COMMON, "A. Ingestion patterns", 0)
    s = T.content_slide(prs, "Four ways data arrives", SHORT, nxt(), TOTAL,
        "Every SIEM receives data through the same four delivery patterns. Agents give the richest host context but their lifecycle is yours. Syslog works for anything that can emit it, at the price of UDP loss and format chaos. API pulls need no agent but poll on a schedule and break when credentials expire. Cloud-native feeds stream near-real-time at scale, with cloud-specific plumbing. Platforms favour patterns per source; they don't invent new ones.",
        f"{COMMON} §A")
    T.table(s, ["Pattern", "Strength", "Weakness"],
            [[clean(r[0]), clean(r[2]), clean(r[3])] for r in rows],
            col_widths=[1.5, 2.2, 2.2], alt="Four ingestion patterns with strengths and weaknesses")

    # 6 — Size the buffer
    s = T.content_slide(prs, "Size the buffer, monitor the silence", SHORT, nxt(), TOTAL,
        "Every hop in the pipeline needs a queue with a disk budget, and the sizing formula is simple: peak events per second, times average event size, times the outage you must survive, times one and a half. At five thousand events per second and eight hundred bytes, four hours needs about fifty-eight gigabytes, so provision roughly ninety. Prefer TCP with TLS end to end, treat UDP as lossy by design, and alert when a critical source goes silent — a dead feed is a blind spot, and blind spots are where attackers live.",
        f"{COMMON} §A (Buffering and loss) + {SECOPS} §3.1")
    T.metric_cards(s, [
        ("EPS × size × outage × 1.5", "buffer sizing formula", "peak EPS · avg event size · tolerable outage"),
        ("≈58 GB → ~90 GB", "worked example", "5,000 EPS × 800 B × 4 h, then provision with headroom"),
    ], y=T.CONTENT_Y + 0.4, h=2.0)
    T.bullets(s, [
        ("Prefer TCP+TLS; ", "UDP syslog has no delivery feedback — lossy by design."),
        ("NTP everywhere: ", "correlation windows assume clocks agree; monitor event-time vs ingest-time lag."),
        ("Alert on silent critical sources: ", "zero events beyond expected silence is an outage until proven otherwise."),
    ], y=T.CONTENT_Y + 2.9, size=19)

    # 7 — One event, four shapes
    headers, rows = X.md_table(COMMON, "B. Parsing and normalization", 0)
    s = T.content_slide(prs, "One event, four shapes", SHORT, nxt(), TOTAL,
        "This is the centrepiece of the deck. One raw event — a failed Windows logon, event 4625, for the service account svc-backup from 203.0.113.9 — lands in four different shapes. SecOps puts the account in target.user.userid and the source in principal.ip. QRadar normalizes to Username and Source IP with a QID category. FortiSIEM encodes the kind in the eventType itself. Wazuh decodes into win.eventdata fields. Same facts, four mappings: normalization is a mapping discipline, not a product feature.",
        f"{COMMON} §B")
    T.table(s, ["Fact", "Google SecOps (UDM)", "IBM QRadar", "FortiSIEM", "Wazuh"],
            [[clean(c) for c in r] for r in rows],
            col_widths=[1.05, 1.65, 1.3, 1.3, 1.7], font=13.5, header_font=14.5,
            alt="One failed-logon event mapped into four platform data models")

    # 8 — Parsers and escape hatches
    headers, rows = X.md_table(COMMON, "B. Parsing and normalization", 1)
    s = T.content_slide(prs, "Parsers and escape hatches", SHORT, nxt(), TOTAL,
        "Each platform gives you a parser and an escape hatch for when the default mapping misses a field: parser extensions in SecOps, the DSM Editor in QRadar, custom parser XML in FortiSIEM, and local child decoders in Wazuh. Three house rules apply everywhere: parsing before normalization — cut fields faithfully, then map semantics; preserve the raw event; and map semantics, not names — the actor's IP, not just an IP that appears in the log. A parser that mis-maps produces detections that fire on the wrong entity, which is worse than no detection.",
        f"{COMMON} §B (escape hatches + house rules)")
    T.table(s, ["Platform", "Parser", "Escape hatch", "Testing"],
            [[clean(c) for c in r] for r in rows],
            col_widths=[1.1, 1.5, 2.2, 1.6], alt="Parser, escape hatch and test tool per platform")

    # 9–15 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: parsing, normalization, enrichment", SHORT, nxt(), TOTAL,
        "Three words carry the whole pipeline, so define them in plain language. Parsing cuts raw log text into named fields: this substring is the account, that one is the source address. Normalization maps each vendor's field names and values into one common model, so a Windows logon and an Okta logon mean the same thing to a rule. Enrichment attaches context the log never carried: who owns this asset, how critical it is, where that address sits, whether threat intelligence has seen it. House rules: parsing before normalization, preserve the raw event, and map semantics, not names.",
        f"{COMMON} §B + {SECOPS} §4.4 (enrichment)")
    T.card_grid(s, [
        ("Parsing — cut the text into fields",
         "Raw log line → named fields: TargetUserName = svc-backup, IpAddress = 203.0.113.9, EventID = 4625.\n\nWhy it exists: you cannot search, join or count text you have not cut into fields."),
        ("Normalization — one model for every vendor",
         "Give every vendor's fields the same names: 'TargetUserName' (Windows) and 'user' (Linux) both become target.user.userid (UDM).\n\nWhy it exists: one rule per behaviour instead of one per vendor, and joins across sources become possible."),
        ("Enrichment — attach context",
         "The event gains what the log never said: SRV-BACKUP01 is the backup server, criticality High; 203.0.113.9 is external, TI: known scanning infrastructure; svc-backup has 90 days of logons only from the backup VLAN — this source is new.\n\nWhy it exists: the same event means different things on a backup server and a test VM — but stale context makes analytics confidently wrong."),
    ], cols=3, h=4.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.6,
            "House rules: parsing before normalization · preserve the raw event · map semantics, not names (the actor's IP, not “an IP in the log”).",
            size=17, color=T.MUTED)

    _, brows = X.md_table(COMMON, "B. Parsing and normalization", 0)
    bmap = {clean(r[0]): clean(r[1]) for r in brows}
    s = T.content_slide(prs, "One raw event, three transformations", SHORT, nxt(), TOTAL,
        "Follow one event through the three transformations. The raw 4625 record carries the account svc-backup, the source 203.0.113.9, a failure result and the host SRV-BACKUP01. Parsing cuts those into fields. Normalization maps them into the common model — here UDM: target dot user dot userid, principal dot ip, security result action BLOCK, target hostname. Enrichment then adds the service-account identity, external-address context and the host's High criticality. Why it matters: a parser that mis-maps a field produces detections that fire on the wrong entity, which is worse than no detection at all.",
        f"{COMMON} §B + {SECOPS} §4.4 (enrichment)")
    T.table(s, ["Fact", "Raw event (4625)", "Parsed field", "Normalized (UDM example)", "Enriched"],
            [["Account", "TargetUserName: svc-backup", "targetUserName = \"svc-backup\"", bmap["Account"], "Service account; normally logs on from the backup VLAN"],
             ["Source IP", "IpAddress: 203.0.113.9", "ipAddress = 203.0.113.9", bmap["Source IP"], "External; TI: known scanning infrastructure (VT/Mandiant); svc-backup's first logon from outside the backup VLAN"],
             ["Result", "EventID 4625 — logon failure", "eventID = 4625", bmap["Result"], "Counts toward brute-force thresholds"],
             ["Host", "Computer: SRV-BACKUP01", "computer = SRV-BACKUP01", bmap["Host"], "Backup server; criticality High"]],
            col_widths=[0.85, 1.7, 1.7, 1.85, 2.1], font=13.5, header_font=14.5, row_h=0.72,
            alt="One 4625 event through parsing, normalization and enrichment")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 1.1,
            "Why it matters: a mis-mapped field makes detections fire on the wrong entity — worse than no detection. Preserve the raw event so a wrong parser can be fixed and re-run.",
            size=18, color=T.TEXT, line_spacing=1.2)

    s = T.content_slide(prs, "Correlation, explained", SHORT, nxt(), TOTAL,
        "Correlation is how separate events become one finding, and it comes in three shapes. A single-event rule fires on one record: shadow-copy deletion (U2) is the incident the first time it appears. A lone failed logon is not a single-event rule — on its own it is usually a mistyped password. A threshold rule counts: ten or more failures for one account inside a window is no longer a typo. A sequence rule orders events: failures followed by a success is the shape of a guessed password working. Night Shift runs all three ideas together: fourteen failures between 02:10 and 02:13, a success at 02:13, and the U1 alert at 02:14. One failed logon is noise; the sequence is the attack.",
        f"{SECOPS} §6 + {COMMON} §C")
    T.bullets(s, [
        ("Single event: ", "one record is enough — vssadmin delete shadows (U2) is the incident the first time it appears. A lone 4625 is not: it is usually a typo."),
        ("Threshold: ", "count within a window — 10+ failures for one account in 10 minutes is no longer a typo."),
        ("Sequence: ", "order matters — failures followed by a success is the shape of a guessed password working."),
        ("Key: ", "which field must match — user? source? both? The key decides which attack you can see."),
    ], y=T.CONTENT_Y + 0.1, size=17.5, gap=6)
    T.timeline(s, [
        ("02:10", "First failure: 203.0.113.9 → svc-backup"),
        ("02:10–02:13", "14 failures accumulate"),
        ("02:13", "Successful logon (4624)"),
        ("02:14", "U1 alert: brute force → success"),
    ], y=T.CONTENT_Y + 3.35, alt="Correlation example: failures, success, alert")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.75, T.CONTENT_W, 0.5,
            "Why it matters: one failed logon is noise; the sequence is the attack. Correlation turns events into evidence.",
            size=17.5, color=T.MUTED)

    _, lrows = X.md_table(COMMON, "C. Detection engineering lifecycle", 0)
    s = T.content_slide(prs, "The detection lifecycle", SHORT, nxt(), TOTAL,
        "Every detection, in every tool, walks the same eight stages: idea, data check, write, test, shadow, tune, promote, review. Walk U1 through them. The idea: brute force followed by success. Data check: are the 4625 and 4624 fields populated — account, source address, result? Write: join failure and success events on the account. Test: editor test run plus a benign trigger, twelve bad passwords on a test account. Shadow: live with alerting off while precision is measured. Tune: structured exclusions for jump hosts. Promote: enable alerting. Review: monthly precision from dispositions. A rule that has never fired on a known positive is a hope, not a control.",
        f"{COMMON} §C + {SECOPS} §5.5")
    stages = ["Idea"] + [clean(r[0]).replace("Shadow / silent", "Shadow") for r in lrows]
    T.chevrons(s, stages, y=T.CONTENT_Y + 0.25, active=4, alt="The eight-stage detection lifecycle")
    left = [
        ("Idea — ", "brute force then success (U1): failures alone are noise, the success is the signal."),
        ("Data check — ", "4625s in the last 7 days: account + source IP populated on ≥99%? An empty IP silently breaks the join."),
        ("Write — ", "join $fail and $ok on the account, 10-minute window, threshold 10."),
        ("Test — ", "editor test run + benign trigger: 12 bad passwords on a test account must fire it."),
    ]
    right = [
        ("Shadow — ", "live rule, alerting off; measure precision before anyone gets paged."),
        ("Tune — ", "structured exclusions (jump hosts) with owner + expiry; adjust threshold from data."),
        ("Promote — ", "enable alerting only after the shadow numbers say the rule earns it."),
        ("Review — ", "monthly precision from dispositions; under 30% for two months → rework."),
    ]
    T.bullets(s, left, x=T.MARGIN, y=T.CONTENT_Y + 1.85, w=5.9, size=16.5, gap=8)
    T.bullets(s, right, x=T.MARGIN + 6.3, y=T.CONTENT_Y + 1.85, w=5.8, size=16.5, gap=8)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.75, T.CONTENT_W, 0.5,
            "Why it matters: “A rule that has never fired on a known positive is a hope, not a control.”",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "MITRE ATT&CK mapping, with an example", SHORT, nxt(), TOTAL,
        "MITRE ATT&CK is a public catalogue of attacker techniques, each with an ID, so an analyst anywhere knows what T1110.001 means. U1 maps to T1110.001, Brute Force: Password Guessing, under the Credential Access tactic. Map honestly: U1 detects password guessing, and it does not claim credential stuffing, which is T1110.004 — precision in mapping matters. This repo pins ATT&CK v20 because IDs move between releases. And coverage is counted only when it is tested: data flows, the rule is live, and its benign-trigger test passes. Rule-exists does not equal covered.",
        f"{COMMON} §D + guides/07-detection-rules-explained.md §Example rule, explained line by line")
    T.metric_cards(s, [
        ("T1110.001", "Brute Force: Password Guessing", "tactic: Credential Access · ATT&CK v20 pin"),
        ("U1", "10+ failures → success, 10 min", "the detection being mapped"),
        ("≠ T1110.004", "not credential stuffing", "honest mapping: claim only what the rule detects"),
    ], y=T.CONTENT_Y + 0.2, h=1.8)
    T.numbered_steps(s, [
        ("Pin the version", "ATT&CK releases about twice a year and IDs move; this repo pins v20."),
        ("Map from the rule packs", "every rule carries a MITRE ATT&CK line; the Navigator layer shows documented coverage."),
        ("Count only tested coverage", "only claim a technique if you have seen the rule fire on a safe test of it. Rule-exists ≠ covered."),
        ("Diff documented vs deployed", "the gap is your deployment backlog."),
    ], y=T.CONTENT_Y + 2.3)

    s = T.content_slide(prs, "Tuning false positives, with numbers", SHORT, nxt(), TOTAL,
        "A false positive is an alert on innocent activity, and tuning is how you afford a rule. Worked example: a noisy logon rule fires 38 alerts a week and only 3 are real, so precision is 3 over 38, about 8 percent. Investigation shows the noise is an expired service-account password retrying from the backup VLAN, plus jump-host retries. Tune in the section 5.5 order: first tighten the logic — require a success after the failures, context not just counts. Second, add a structured exclusion scoped narrowly: svc-backup only when the source is the backup VLAN, in a reference list with an owner and an expiry — never exclude the account itself, because Night Shift attacks svc-backup from outside. Third, raise the threshold only if the data supports it: 10 to 12 is safe here, while 20 would miss Night Shift's 14 failures, a false negative. Fourth, narrow scope with labels. Every tuning step trades precision for recall, so after each change check that the known positive — Night Shift, 14 failures then a success — still fires. Result in this worked example: 4 alerts a week, 3 real, precision 75 percent. A SOC that tolerates noisy rules trains analysts to ignore alerts.",
        f"guides/07-detection-rules-explained.md §False positives and tuning + {SECOPS} §5.5–§5.6")
    T.metric_cards(s, [
        ("38 / week", "alerts before tuning", "worked example"),
        ("3", "real incidents among them", "35 false positives: expired svc password + jump-host retries"),
        ("≈8%", "precision (3 ÷ 38)", "under 30% → rework or demote"),
    ], y=T.CONTENT_Y + 0.2, h=1.9)
    T.numbered_steps(s, [
        ("Tighten logic first", "require success after failures — context, not just counts."),
        ("Structured exclusion", "svc-backup only from the backup VLAN; owner + expiry. Never exclude the account."),
        ("Raise threshold — carefully", "10 → 12 here; 20 would miss Night Shift's 14 failures."),
        ("Narrow scope with labels", "§5.5 order; after each step the known positive must still fire (recall)."),
    ], y=T.CONTENT_Y + 2.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Result (worked example): 4 alerts/week · 3 real · precision 75% — noisy rules train analysts to ignore alerts.",
            size=16.5, color=T.TEXT, line_spacing=1.2)

    _, mrows = X.md_table(SECOPS, "10. Dashboards & reporting", 0)
    mdef = {clean(r[1]): clean(r[2]) for r in mrows}
    s = T.content_slide(prs, "SOC metrics: MTTD, MTTA, MTTC — worked", SHORT, nxt(), TOTAL,
        "Metrics only help if they are defined once and published beside the dashboard. MTTD is the mean of first alert minus earliest malicious event, over confirmed incidents. Night Shift: the first malicious event is 02:10 and the alert lands at 02:14, so MTTD is 4 minutes. Response time splits into MTTA, alert to acknowledged, and MTTC, alert to containment — Night Shift contained 9 minutes after the alert. Rule precision is true positives over all alerts per rule, the number the tuning slide just moved. Why it matters: undefined metrics get gamed, and a quietly redefined metric manufactures improvement that never happened. Never change a definition silently.",
        f"{SECOPS} §10 + §12 + {COMMON} §E")
    T.table(s, ["Metric", "Definition (guide §10)", "Night Shift, worked"],
            [["MTTD", mdef["MTTD"], "02:14 alert − 02:10 first event = 4 min"],
             ["MTTA", mdef["MTTA"], "02:14 → 02:19 = 5 min (illustrative ack; track P90 by severity)"],
             ["MTTC", mdef["MTTC"], "contained 9 min after the 02:14 alert"],
             ["Rule precision", mdef["Rule precision"], "worked example: 3/38 ≈ 8% → 3/4 = 75% after tuning"]],
            col_widths=[1.3, 3.4, 2.6], font=14, header_font=14.5, row_h=0.72,
            alt="MTTD, MTTA, MTTC and rule precision with Night Shift values")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 1.2,
            "‘MTTR’ is used loosely — say which leg you mean: to containment (= MTTC) or to closure. Why it matters: undefined metrics get gamed. Define them once, publish the definitions beside the dashboard, and never change one silently.",
            size=18, line_spacing=1.2)

    # 16–17 — Rosetta stone
    headers, rows = X.md_table(SEC_README, "Terminology Rosetta stone", 0)
    rows = [[clean(c) for c in r] for r in rows]
    s = T.content_slide(prs, "Rosetta stone (1/2)", SHORT, nxt(), TOTAL,
        "The Rosetta stone is the single most useful table for switching tools or interviewing across them. Read across a row and you can translate any concept: the normalized data model is UDM in SecOps, normalized fields plus a QID map in QRadar, CMDB-aware event attributes in FortiSIEM, and decoded fields with no enforced schema in Wazuh. The alert container row matters most at 2 a.m.: a case, an offense, an incident, or an alert document with no native case object.",
        f"{SEC_README} §Terminology Rosetta stone")
    T.table(s, ["Concept", "Google SecOps", "IBM QRadar", "FortiSIEM", "Wazuh"], rows[:5],
            col_widths=[1.35, 1.6, 1.45, 1.55, 1.6], font=14,
            alt="Rosetta stone part 1: data model, parser, data source, correlation rule, alert container")
    s = T.content_slide(prs, "Rosetta stone (2/2)", SHORT, nxt(), TOTAL,
        "Part two covers the working vocabulary: watchlists become reference lists, reference sets, watch lists or CDB lists depending on the tool; query languages run from UDM search and AQL to Analytics search and DQL. The dagger marks cells that drift between releases — behaviour analytics and SOAR packaging change fastest, so verify those cells against current vendor docs before you build on them.",
        f"{SEC_README} §Terminology Rosetta stone")
    T.table(s, ["Concept", "Google SecOps", "IBM QRadar", "FortiSIEM", "Wazuh"], rows[5:],
            col_widths=[1.35, 1.6, 1.45, 1.55, 1.6], font=14,
            alt="Rosetta stone part 2: watchlist, query language, behaviour analytics, SOAR")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.55)

    # 18–19 — Comparison matrix
    headers, rows = X.md_table(SEC_README, "Comparison matrix", 0)
    rows = [[clean(c) for c in r] for r in rows]
    s = T.content_slide(prs, "Comparison matrix (1/2)", SHORT, nxt(), TOTAL,
        "Read these cells as facts or tendencies, not scores — there is no winner column. Deployment is the sharpest split: SecOps is cloud SaaS only with forwarders on-prem; QRadar is on-prem software and appliances, and note the dagger: the QRadar SaaS assets were divested to Palo Alto Networks in 2024, while IBM retains the on-prem SIEM and SOAR. Detection languages range from multi-event YARA-L to XML rules. Threat-intel and UEBA cells carry daggers because packaging drifts.",
        f"{SEC_README} §Comparison matrix + {QRADAR} §1 (product status)")
    T.table(s, ["Dimension", "Google SecOps", "IBM QRadar (on-prem)", "FortiSIEM", "Wazuh"], rows[:6],
            col_widths=[1.25, 1.6, 1.6, 1.5, 1.45], font=13.5, header_font=14,
            alt="Comparison matrix part 1: deployment, data model, detection language, search, threat intel, UEBA")
    s = T.content_slide(prs, "Comparison matrix (2/2)", SHORT, nxt(), TOTAL,
        "Part two covers operations and fit. SOAR is integrated in SecOps, a separate product for QRadar and FortiSIEM, and assembled from active response plus open-source tools in Wazuh. Cost-model cells describe how each platform meters — packages, EPS, devices plus EPS, or free software with infrastructure and people costs — never prices, because prices change and metering mechanics are what shape behaviour. Best-fit and learning-curve rows are tendencies to test against your own estate, not verdicts.",
        f"{SEC_README} §Comparison matrix")
    T.table(s, ["Dimension", "Google SecOps", "IBM QRadar (on-prem)", "FortiSIEM", "Wazuh"], rows[6:],
            col_widths=[1.25, 1.6, 1.6, 1.5, 1.45], font=13.5, header_font=14,
            alt="Comparison matrix part 2: SOAR, multi-tenancy, cost model, best fit, learning curve, lab-friendliness")

    # 20 — How to choose
    s = T.content_slide(prs, "How to choose: six questions", SHORT, nxt(), TOTAL,
        "There is no winner — answer these six questions and the matrix narrows itself. Must data stay on-prem? That points to QRadar, FortiSIEM or Wazuh; a cloud-first estate points to SecOps. Licence budget versus people budget: Wazuh trades licence cost for engineering time, commercial platforms trade the reverse. Estate gravity matters: a Fortinet-heavy network makes FortiSIEM's CMDB pay off, Google-heavy estates get native SecOps feeds, and existing QRadar skills are an asset. Then multi-tenancy, host-telemetry depth, and the skills your team already has.",
        f"{SEC_README} §How to choose")
    T.card_grid(s, [
        ("1 · Deployment constraints", "Must data stay on-prem (regulated, OT, residency)? → QRadar / FortiSIEM / Wazuh. Cloud-first? → SecOps."),
        ("2 · Budget model", "Licence budget vs people budget. Wazuh trades licence cost for engineering time; commercial platforms trade the reverse."),
        ("3 · Estate gravity", "Fortinet-heavy → FortiSIEM Fabric/CMDB. Google Workspace/GCP → SecOps native feeds. Existing QRadar skills → QRadar."),
        ("4 · MSSP / multi-tenant", "FortiSIEM is built for it; SecOps environments and QRadar domains work; Wazuh needs engineering."),
        ("5 · Host telemetry depth", "FIM/SCA/compliance on endpoints is Wazuh's home turf; very-high-EPS network analytics favour commercial engines or SecOps cloud scale."),
        ("6 · Team skills", "XML-and-Linux team → Wazuh. GUI analysts → FortiSIEM/QRadar. Detection engineers who write code → YARA-L or Wazuh XML."),
    ], cols=3)

    # 21 — Lifecycle
    s = T.content_slide(prs, "One lifecycle, four toolboxes", SHORT, nxt(), TOTAL,
        "Detection engineering runs one lifecycle in every tool: idea, data check, write, test, shadow mode, tune, promote, review. Only the buttons differ — shadow mode means alerting off in SecOps, offense action off in QRadar, test mode in FortiSIEM, and level-zero rules in Wazuh. Whatever the mechanism: rules in Git, peer review before production, a benign-trigger positive test per rule, and re-test after parser changes. A rule that has never fired on a known positive is a hope, not a control.",
        f"{COMMON} §C")
    T.chevrons(s, ["Idea", "Data check", "Write", "Test", "Shadow", "Tune", "Promote", "Review"],
               y=T.CONTENT_Y + 0.6, active=4, alt="The eight-stage detection engineering lifecycle")
    T.quote(s, "A rule that has never fired on a known positive is a hope, not a control.",
            T.MARGIN, T.CONTENT_Y + 2.4, T.CONTENT_W, size=22)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.9, T.CONTENT_W, 1.0,
            "Shadow mode per tool: SecOps — live rule, alerting off · QRadar — offense action off · FortiSIEM — test mode † · Wazuh — level 0 / no-alert rules.",
            size=17, color=T.MUTED)

    # 22 — Same rule, four dialects
    yaral = X.first_code(SECOPS, "5.6 Worked example U1")
    wazuh_xml = X.first_code(WAZUH, "U1")
    forti_xml = X.first_code(FORTI, "U1. Brute force")
    s = T.content_slide(prs, "Same rule, four dialects", SHORT, nxt(), TOTAL,
        "Here is U1 — ten or more failed logons for one account, then a success within ten minutes — in four spellings. YARA-L joins two event variables on a user placeholder only, so SecOps keys on the account alone; QRadar, FortiSIEM and Wazuh also key on the source. QRadar pairs a threshold building block with a sequence rule and indexes the offense on the source IP. FortiSIEM aggregates two subpatterns joined by FOLLOWED_BY on shared group-by keys. Wazuh counts with frequency rules pinned by same_field. Spelling differs; intent doesn't. Deck 06 walks every line.",
        f"{SECOPS} §5.6 + {QRADAR} §5 U1 + {FORTI} §5 U1 + {WAZUH} §5 U1")
    pw = (T.CONTENT_W - 0.3) / 2
    ph = (T.CONTENT_H - 0.3) / 2
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.6",
                 "events:\n  $fail.security_result.action = \"BLOCK\"\n  $ok.security_result.action = \"ALLOW\"\n  $fail.target.user.userid = $user\n  $ok.target.user.userid = $user\nmatch: $user over 10m\ncondition: $fail and $ok and\n  $failed_count >= 10  // … §5.6",
                 T.MARGIN, T.CONTENT_Y + 0.1, pw, ph, size=12.5)
    T.code_panel(s, "QRadar CRE spec · ibm-qradar.md §5",
                 "BB: >=10 auth failures,\n  same source IP + username, 10m\nRule: BB FOLLOWED BY success\n  same IP + username, 10m\nGuard: not in BB:FalsePositive\nResponse: offense indexed\n  on source IP",
                 T.MARGIN + pw + 0.3, T.CONTENT_Y + 0.1, pw, ph, size=12.5)
    T.code_panel(s, "FortiSIEM subpatterns · fortisiem.md §5",
                 "<subpattern id=\"A\" COUNT>=10\n  groupBy=\"user,srcIpAddr\" 10m/>\n<subpattern id=\"B\" success\n  groupBy=\"user,srcIpAddr\"/>\n<relationship FOLLOWED_BY\n  from=\"A\" to=\"B\" within=\"10m\"/>",
                 T.MARGIN, T.CONTENT_Y + 0.1 + ph + 0.25, pw, ph, size=12.5)
    T.code_panel(s, "Wazuh XML · wazuh.md §5",
                 "<rule id=\"100102\" level=\"10\"\n  frequency=\"10\" timeframe=\"300\">\n  <if_matched_sid>100101</…>\n  <same_field>…ipAddress</…>\n<rule id=\"100103\" level=\"14\"\n  timeframe=\"600\">  <!-- success -->",
                 T.MARGIN + pw + 0.3, T.CONTENT_Y + 0.1 + ph + 0.25, pw, ph, size=12.5)

    # 23 — ATT&CK honestly
    s = T.content_slide(prs, "Proving ATT&CK coverage honestly", SHORT, nxt(), TOTAL,
        "Coverage claims are easy to inflate, so the method is strict. First, pin the ATT&CK version — this repo pins ATT&CK v20, the version the Sigma pack uses; v20 renumbered the defense-impairment family, for example T1070.001 became T1685.005. Second, map from the rule packs and generate a Navigator layer with the repo's attack_layer.py tool. Third, count only tested coverage: a technique is covered when data flows, a rule is live, and its benign-trigger test passes. Fourth, diff documented against deployed coverage — the gap is your deployment backlog. Rule-exists does not equal covered.",
        f"{COMMON} §D")
    T.numbered_steps(s, [
        ("Pin the version", "this repo pins ATT&CK v20 (IDs move between releases — v20 renumbered T1070.001 → T1685.005)."),
        ("Map from the packs", "every rule carries a MITRE ATT&CK line; tools/attack_layer.py generates the Navigator layer (documented coverage)."),
        ("Count only tested coverage", "only claim a technique if you have seen the rule fire on a safe test of it. Rule-exists ≠ covered."),
        ("Diff documented vs deployed", "export live rules, aggregate the same way; the gap is your deployment backlog."),
    ])

    # 24 — Ten metrics
    headers, rows = X.md_table(SECOPS, "10. Dashboards & reporting", 0)
    s = T.content_slide(prs, "Ten metrics, defined once", SHORT, nxt(), TOTAL,
        "Ten metrics, defined once and published beside the dashboard. MTTD, MTTA and MTTC track detection, acknowledgement and containment speed on confirmed incidents. Rule precision below thirty percent means rework. Source-health SLA targets ninety-nine percent of critical log types in band. ATT&CK coverage counts tested techniques only. The discipline matters more than the tooling: pick few metrics, define them once, and never change a definition silently — a quietly redefined metric manufactures improvement that never happened.",
        f"{SECOPS} §10 + {COMMON} §E")
    T.table(s, ["Metric", "Definition", "Direction"],
            [[clean(r[1]), clean(r[2]), clean(r[3])] for r in rows],
            col_widths=[1.6, 3.4, 1.3], font=13.5, header_font=14.5, row_h=0.44,
            alt="Ten SOC metrics with definitions and direction")

    # 25 — Night Shift timeline
    s = T.content_slide(prs, "Night Shift: one incident, four tools", SHORT, nxt(), TOTAL,
        "Night Shift is the shared incident every platform guide investigates, and all four guides now use identical canonical facts. At 02:10 an external address, 203.0.113.9, starts brute-forcing the svc-backup service account on SRV-BACKUP01. Fourteen failures land by 02:13, when a logon succeeds. The U1 detection fires at 02:14, LSASS access follows at 02:16, shadow copies are deleted at 02:17, and at 02:19 the host reaches a threat-intel-listed destination. Each platform deck replays this night with its own telemetry and pivots.",
        f"{SEC_README} (Night Shift canonical facts) + {SECOPS} §12")
    T.timeline(s, [
        ("02:10", "Brute force begins: 203.0.113.9 → svc-backup"),
        ("02:13", "14th failure, then a successful logon"),
        ("02:14", "U1 detection: brute force → success"),
        ("02:16", "LSASS access on SRV-BACKUP01"),
        ("02:17", "U2: vssadmin delete shadows"),
        ("02:19", "U3: egress to TI-listed 203.0.113.66"),
    ], y=T.CONTENT_Y + 1.6, alt="Night Shift canonical timeline")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.15, T.CONTENT_W, 0.8,
            "Canonical facts — identical in all four guides: attacker 203.0.113.9 · host SRV-BACKUP01 (10.0.5.23) · MTTD 4 min · MTTC 9 min (SecOps §12).",
            size=16.5, color=T.MUTED)

    # 26 — Where the incident lives
    s = T.content_slide(prs, "Where the incident lives", SHORT, nxt(), TOTAL,
        "The container shapes the analyst's night. In SecOps the detections group into a case with outcome fields attached. In QRadar they become offenses — indexed, magnitude-scored, and chained by shared host and user. In FortiSIEM they arrive as an incident cluster carrying CMDB context: the target is the backup server, criticality High. In Wazuh there is no native case object, so level-14 alerts open a TheHive case by webhook and the case tool becomes the system of record. Same night, four workspaces.",
        f"{SECOPS} §12 + {QRADAR} §12 + {FORTI} §12 + {WAZUH} §12")
    T.card_grid(s, [
        ("Google SecOps — case", "Detections → alerts → grouped case; enrichment adds asset criticality, TI verdict, account baseline."),
        ("IBM QRadar — offense", "Offenses indexed on source IP / host, magnitude-scored; four offenses chain into one incident."),
        ("FortiSIEM — incident", "Incident cluster with CMDB context: SRV-BACKUP01, criticality High, business service “Backup”."),
        ("Wazuh — alert docs → case", "No native case object: level-14 alert opens a TheHive case via webhook; Shuffle runs containment."),
    ], cols=4, h=3.4)

    # 27 — Closing
    s = T.content_slide(prs, "Closing: where to go next", SHORT, nxt(), TOTAL,
        "You now have the map: one pipeline, four data models, one lifecycle, and one incident seen four ways. Deck 01 goes deep on Google SecOps, deck 02 on its SOAR, decks 03 to 05 cover QRadar, FortiSIEM and Wazuh on the same skeleton, deck 06 translates one detection across five dialects, and deck 07 turns the repo into interview preparation. The guides are the source of truth — every slide in this series names its guide section in the notes. Pick a good first issue and contribute; the ten-minute path is in CONTRIBUTING.md.",
        f"{SEC_README} §Reading order + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/siem-platforms/ is this deck's source. Licence: MIT."),
        ("Go deeper", "Next: Deck 01 Google SecOps. Reading order: Common concepts → your platform → the other three §5 worked examples."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Deck 06 flags open work: U2/U3 need Sigma versions."),
        ("Interview angle", "“Agent vs syslog for Windows servers?” — practise the Common Concepts answer aloud, then the Rosetta stone."),
    ], cols=4, h=3.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 1.1,
            "Deck map: 00 Overview · 01 SecOps · 02 SecOps SOAR · 03 QRadar · 04 FortiSIEM · 05 Wazuh · 06 Detection Engineering · 07 Career & Interview Prep\nSister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=16.5, color=T.MUTED, line_spacing=1.25)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
