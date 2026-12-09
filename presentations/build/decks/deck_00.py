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
TOTAL = 20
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

    # 9–10 — Rosetta stone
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

    # 11–12 — Comparison matrix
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

    # 13 — How to choose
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

    # 14 — Lifecycle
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

    # 15 — Same rule, four dialects
    yaral = X.first_code(SECOPS, "5.6 Worked example U1")
    wazuh_xml = X.first_code(WAZUH, "U1")
    forti_xml = X.first_code(FORTI, "U1. Brute force")
    s = T.content_slide(prs, "Same rule, four dialects", SHORT, nxt(), TOTAL,
        "Here is U1 — ten or more failed logons for one account from one source, then a success within ten minutes — in four spellings. YARA-L joins two event variables on a user placeholder. QRadar pairs a threshold building block with a sequence rule and indexes the offense on the source IP. FortiSIEM aggregates two subpatterns joined by FOLLOWED_BY on shared group-by keys. Wazuh counts with frequency rules pinned by same_field. Spelling differs; intent doesn't. Deck 06 walks every line.",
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

    # 16 — ATT&CK honestly
    s = T.content_slide(prs, "Proving ATT&CK coverage honestly", SHORT, nxt(), TOTAL,
        "Coverage claims are easy to inflate, so the method is strict. First, pin the ATT&CK version — this repo pins ATT&CK v20, the version the Sigma pack uses; v20 renumbered the defense-impairment family, for example T1070.001 became T1685.005. Second, map from the rule packs and generate a Navigator layer with the repo's attack_layer.py tool. Third, count only tested coverage: a technique is covered when data flows, a rule is live, and its benign-trigger test passes. Fourth, diff documented against deployed coverage — the gap is your deployment backlog. Rule-exists does not equal covered.",
        f"{COMMON} §D")
    T.numbered_steps(s, [
        ("Pin the version", "this repo pins ATT&CK v20 (IDs move between releases — v20 renumbered T1070.001 → T1685.005)."),
        ("Map from the packs", "every rule carries a MITRE ATT&CK line; tools/attack_layer.py generates the Navigator layer (documented coverage)."),
        ("Count only tested coverage", "data flows + rule live + benign-trigger test passes. Rule-exists ≠ covered."),
        ("Diff documented vs deployed", "export live rules, aggregate the same way; the gap is your deployment backlog."),
    ])

    # 17 — Ten metrics
    headers, rows = X.md_table(SECOPS, "10. Dashboards & reporting", 0)
    s = T.content_slide(prs, "Ten metrics, defined once", SHORT, nxt(), TOTAL,
        "Ten metrics, defined once and published beside the dashboard. MTTD, MTTA and MTTC track detection, acknowledgement and containment speed on confirmed incidents. Rule precision below thirty percent means rework. Source-health SLA targets ninety-nine percent of critical log types in band. ATT&CK coverage counts tested techniques only. The discipline matters more than the tooling: pick few metrics, define them once, and never change a definition silently — a quietly redefined metric manufactures improvement that never happened.",
        f"{SECOPS} §10 + {COMMON} §E")
    T.table(s, ["Metric", "Definition", "Direction"],
            [[clean(r[1]), clean(r[2]), clean(r[3])] for r in rows],
            col_widths=[1.6, 3.4, 1.3], font=13.5, header_font=14.5, row_h=0.44,
            alt="Ten SOC metrics with definitions and direction")

    # 18 — Night Shift timeline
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

    # 19 — Where the incident lives
    s = T.content_slide(prs, "Where the incident lives", SHORT, nxt(), TOTAL,
        "The container shapes the analyst's night. In SecOps the detections group into a case with outcome fields attached. In QRadar they become offenses — indexed, magnitude-scored, and chained by shared host and user. In FortiSIEM they arrive as an incident cluster carrying CMDB context: the target is the backup server, criticality High. In Wazuh there is no native case object, so level-14 alerts open a TheHive case by webhook and the case tool becomes the system of record. Same night, four workspaces.",
        f"{SECOPS} §12 + {QRADAR} §12 + {FORTI} §12 + {WAZUH} §12")
    T.card_grid(s, [
        ("Google SecOps — case", "Detections → alerts → grouped case; enrichment adds asset criticality, TI verdict, account baseline."),
        ("IBM QRadar — offense", "Offenses indexed on source IP / host, magnitude-scored; four offenses chain into one incident."),
        ("FortiSIEM — incident", "Incident cluster with CMDB context: SRV-BACKUP01, criticality High, business service “Backup”."),
        ("Wazuh — alert docs → case", "No native case object: level-14 alert opens a TheHive case via webhook; Shuffle runs containment."),
    ], cols=4, h=3.4)

    # 20 — Closing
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
