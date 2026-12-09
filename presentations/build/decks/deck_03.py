"""Deck 03 — IBM QRadar (on-prem): Offenses, Building Blocks and AQL.

Outline: presentations/DESIGN.md §2.0 skeleton + Deck 03 table, with
slide 2b (product status) inserted before the agenda; skeleton slides
26+27 are merged (28), plus 6 concept-explainer slides after "Two big
ideas" = 34. All numbers and code are pulled from
the guide at build time (extract.py); notes end with source + section.
Night Shift uses the canonical harmonised facts.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
import theme as T
import extract as X

SHORT = "03 · IBM QRadar"
TOTAL = 34
G = "guides/siem-platforms/ibm-qradar.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"
VAL = "syntax-reviewed, not console-tested"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def divider(prs, nxt, part, title, learn, notes, source):
    s = T.content_slide(prs, title, SHORT, nxt(), TOTAL, notes, source)
    T._text(s, T.W - T.MARGIN - 4.6, T.CONTENT_Y + 0.4, 4.6, 2.2, f"{part:02d}",
            size=110, color=T.SURFACE_ALT, bold=True, align=PP_ALIGN.RIGHT)
    T._text(s, T.MARGIN, T.CONTENT_Y + 1.1, 7.5, 0.5, f"PART {part}",
            size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN, T.CONTENT_Y + 1.75, 7.5, 1.2, learn, size=20, color=T.MUTED, line_spacing=1.2)
    return s


def chip(slide, text=VAL, x=None, y=None):
    x = T.W - T.MARGIN - 4.3 if x is None else x
    y = T.CONTENT_Y + T.CONTENT_H - 0.55 if y is None else y
    T._box(slide, x, y, 4.3, 0.42, fill=T.BG, line=T.ACCENT, line_w=1.25, radius=0.5)
    T._text(slide, x, y + 0.06, 4.3, 0.3, text, size=11.5, color=T.ACCENT, bold=True, align=PP_ALIGN.CENTER)


def hunts_pick(code, tags):
    import re
    parts = re.split(r"(?m)(?=^-- H\d )", code)
    out = []
    for t in tags:
        hit = [p.strip("\n") for p in parts if p.startswith(f"-- {t} ")]
        assert len(hit) == 1, (t, hit)
        out.append(hit[0])
    return "\n\n".join(out)


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "03", "IBM QRadar (on-prem): Offenses, Building Blocks and AQL",
                  "QRadar operators, migrating teams, interviewees · Last verified 2026-12",
                  "Welcome to the QRadar deck. You will first understand the post-2024 product reality — which QRadar line IBM still owns and which was sold — then master the three ideas that make QRadar work: offense indexing, building blocks and the network hierarchy. The deck follows the shared platform skeleton, with one extra slide up front because product status is the most accuracy-sensitive topic in this series. Every number and code block comes from the guide, named in the notes.",
                  f"{G} (intro)")
    n = 1

    # 2 (2b) — Product status
    s = T.content_slide(prs, "Product status: read this first", SHORT, nxt(), TOTAL,
        "Palo Alto Networks completed its acquisition of IBM's QRadar SaaS assets on 4 September 2024; IBM dates the divestiture 5 September 2024. The acquired SaaS products were given end-of-life dates of 14 April 2026 for the first group and 31 August 2026 for the second group, with Cortex XSIAM as the offered migration path for eligible customers. IBM retained the on-premises products, QRadar SIEM and QRadar SOAR, and the Palo Alto Networks notice explicitly does not affect IBM QRadar on-premise products or SKUs. This guide targets QRadar SIEM 7.5.x on-premises; a 7.6.0 release has been reported as generally available in 2026, so verify current roadmap and support before planning.",
        f"{G} §1 (Product status)")
    T.timeline(s, [
        ("4 Sep 2024", "Palo Alto Networks completes acquisition of QRadar SaaS assets (IBM dates it 5 Sep 2024)"),
        ("14 Apr 2026", "SaaS end of life — first group"),
        ("31 Aug 2026", "SaaS end of life — second group"),
        ("Migration path", "Cortex XSIAM offered to eligible SaaS customers"),
        ("IBM retains", "On-prem QRadar SIEM + QRadar SOAR"),
    ], y=T.CONTENT_Y + 1.7, alt="QRadar product-status timeline")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.25, T.CONTENT_W, 0.9,
            "Guide targets QRadar SIEM 7.5.x on-premises · 7.6.0 GA reported in 2026. The divested SaaS line and the retained on-prem line are different products — do not mix them.",
            size=17, color=T.MUTED, line_spacing=1.2)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.12)

    # 3 — Promise + agenda
    s = T.content_slide(prs, "Promise and agenda", SHORT, nxt(), TOTAL,
        "The promise: understand the product reality, then master offense indexing, building blocks and the network hierarchy. Six parts carry us there. Platform covers components, licensing mechanics and log-source onboarding. Data explains DSMs, the QID map, custom properties and hierarchy. Detection builds U1, U2 and U3 as building blocks plus rules. Operations covers offenses, magnitude, threat intelligence, UEBA, AQL hunting and SOAR. Night Shift replays one incident as four chained offenses. Adopt closes with the roadmap, accuracy register, migration and interview angles.",
        f"{G} (intro) + presentations/DESIGN.md §2.0")
    T.quote(s, "You'll understand the post-2024 product reality, then master offense indexing, building blocks and the network hierarchy.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=22)
    T.card_grid(s, [
        ("Part 1 · Platform", "Components, EPS/FPM mechanics, log sources = DSM + protocol."),
        ("Part 2 · Data", "DSMs, QID map, custom properties, network hierarchy."),
        ("Part 3 · Detection", "CRE anatomy, then U1, U2 and U3 as blocks + rules."),
        ("Part 4 · Operations", "Offenses, magnitude, TI, UEBA, AQL hunts, QRadar SOAR."),
        ("Part 5 · Night Shift", "Four offenses, one chained incident, magnitude 8."),
        ("Part 6 · Adopt", "Eight-week roadmap, pitfalls, migration, interview angles."),
    ], cols=3, y=T.CONTENT_Y + 1.65, h=3.3)

    # 4 — At a glance
    s = T.content_slide(prs, "IBM QRadar at a glance", SHORT, nxt(), TOTAL,
        "Three facts frame the platform. Deployment is on-premises software and appliances you run: all-in-one for labs and small estates, distributed Console, Event Collector, Event Processor, Data Node and App Host for production — and IBM no longer operates a QRadar SaaS edition. The data model is normalized event and flow fields plus a QID map into high- and low-level categories, parsed by DSMs. Detection uses CRE rules built from tests and reusable building blocks, producing offenses, with AQL for search. The repo holds 137 explained detections and 44 platform implementations, ten of them for QRadar.",
        f"{G} (At a glance)")
    T.metric_cards(s, [
        ("On-prem", "Deployment", "software/appliances: all-in-one or distributed"),
        ("QID map", "Data model", "normalized fields → categories, parsed by DSMs"),
        ("CRE + AQL", "Detection language", "rules + building blocks → offenses; AQL searches"),
    ], y=T.CONTENT_Y + 0.6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.4, T.CONTENT_W, 1.3,
            "Repo context: 137 explained detections across 10 packs · 44 platform implementations counted separately (YARA-L 14 · QRadar 10 · FortiSIEM 10 · Wazuh 10).",
            size=18, color=T.MUTED, line_spacing=1.2)

    # 5 — Shines / hurts
    s = T.content_slide(prs, "Where it shines, where it hurts", SHORT, nxt(), TOTAL,
        "QRadar shines through its offense model: indexed, magnitude-scored offenses chain multi-rule incidents into one story. Building blocks give detection engineering a reusable vocabulary, AQL queries events and flows with one language, and DSMs plus apps cover deep source coverage. It hurts through complexity: many component types to run, wizard-built rules that resist detection-as-code, and EPS and FPM licensing that punishes noisy sources — dropped events are dropped detections. Above all, the product line is in transition since the 2024 SaaS divestiture, so version and lifecycle checks are part of every plan.",
        f"{G} (Where it shines / where it hurts) + §1")
    T.card_grid(s, [
        ("Where it shines", "Offense model with magnitude · building blocks as reusable vocabulary · AQL over events and flows · deep DSMs and apps."),
        ("Where it hurts", "Many component types · wizard rules resist detection-as-code · EPS/FPM punishes noise · product line in transition since 2024."),
    ], cols=2, h=3.6)

    # 6 — Divider Part 1
    divider(prs, nxt, 1, "Part 1 — Platform",
            "What you will learn: the component pipeline, EPS/FPM mechanics, and log-source onboarding.",
            "Part one is the platform. We will trace events from sources through Event Collectors that parse and coalesce, into Event Processors that store and correlate, up to the Console that presents offenses. Then licensing mechanics — EPS is a rate, not a volume — and integration, where every log source binds a DSM to a protocol. Two standing rules run through the part: monitor silent sources, and keep clocks disciplined, because sequence rules assume NTP-synced sources.",
            f"{G} §1–§3")

    # 7 — Architecture
    s = T.content_slide(prs, "Architecture: collectors parse, processors correlate", SHORT, nxt(), TOTAL,
        "Collectors parse and coalesce, processors store and correlate, the Console presents. Event Collectors receive events, parse them with DSMs, normalize, coalesce repetitive events and forward to an Event Processor, buffering through outages. Event Processors store events in Ariel and run the Custom Rules Engine that creates offenses. Flow Processors handle NetFlow, IPFIX, sFlow and QFlow records. Data Nodes add Ariel storage without extra correlation capacity, and App Hosts run apps off the Console. Events and flows are separate Ariel tables, a distinction that matters in rules and AQL. The guide targets 7.5.x; 7.6.0 GA was reported in 2026.",
        f"{G} §1")
    T.flow(s, ["Sources", "Event Collector (DSM parse, coalesce)", "Event Processor (Ariel, CRE)", "Console (offenses, search)", "QRadar SOAR"],
           y=T.CONTENT_Y + 1.0, active=2, alt="QRadar architecture flow")
    T.bullets(s, [
        ("Flow Processor ", "stores flows separately; Data Node adds retention; App Host runs apps."),
        ("Events ≠ flows: ", "separate Ariel tables — rules and AQL treat them differently."),
        ("Targets 7.5.x; ", "7.6.0 GA reported in 2026 — verify current lifecycle."),
    ], y=T.CONTENT_Y + 3.1, size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.12)

    # 8 — Licensing
    s = T.content_slide(prs, "Licensing: EPS is a rate, not a volume", SHORT, nxt(), TOTAL,
        "Mechanics only, no prices. QRadar has historically been licensed by events per second and flows per minute, with pools allocated across processors, and IBM has moved parts of its portfolio toward other metrics, so verify the current model. EPS is a rate, not a volume: a source quiet all month that screams during an incident consumes the same pool as your best source. Burst buffering queues over-license events, but sustained overload drops them — and dropped events are dropped detections. Coalescing eases EPS and storage yet can hide burst shape from naive count rules. Filter at source: the cheapest EPS is the event never sent.",
        f"{G} §2")
    T.bullets(s, [
        ("EPS is a rate, not a volume ", "— know peak-to-average per source."),
        ("Burst/overflow: ", "sustained over-license ingestion queues or drops events."),
        ("Coalescing ", "eases EPS/storage; count rules must handle the count field."),
        ("Filter at source; ", "FPM licenses flows separately; add-ons separate."),
    ], size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.15)

    # 9 — Integration
    _, irows = X.md_table(G, "3. Integration mechanisms", 0)
    pick = [0, 1, 2, 3, 4, 5, 8]
    s = T.content_slide(prs, "Integration: log source = DSM + protocol", SHORT, nxt(), TOTAL,
        "Data onboards as log sources: each binds a source identity to a DSM, how to parse, and a protocol, how to collect. Windows arrives via WinCollect or agentless polling; Linux via syslog with TCP preferred; SaaS and identity providers via the Universal Cloud REST API; databases via JDBC; custom sources via the Universal DSM and DSM Editor. Auto-discovery is convenient and dangerous, creating duplicates and SIM Generic unknowns that parse nothing. Onboard deliberately: create the source, confirm parsing in Log Activity, then enable rules. Monitor last-event time per critical source, because token expiry silently stops ingestion.",
        f"{G} §3")
    T.table(s, ["Source category", "Mechanism / protocol", "Gotchas"],
            [[clean(irows[i][0]), clean(irows[i][1]), clean(irows[i][2])] for i in pick],
            col_widths=[1.6, 2.2, 2.4], font=13.5,
            alt="QRadar integration mechanisms by source category")

    # 10 — Divider Part 2
    divider(prs, nxt, 2, "Part 2 — Data",
            "What you will learn: DSMs and the QID map, custom properties, and the network hierarchy.",
            "Part two is data. A DSM extracts normalized fields and maps each event type to a QID in the QID map, rolling up into low- and high-level categories. That taxonomy is QRadar's normalization: rules test categories such as authentication failure instead of vendor codes, so detections survive vendor swaps. We will map the 4625 event, then cover the two big ideas — custom properties with their optimization choice, and the network hierarchy that must exist before rules.",
            f"{G} §4")

    # 11 — 4625 in QRadar
    s = T.content_slide(prs, "Parsing: the 4625 event in QRadar", SHORT, nxt(), TOTAL,
        "A Windows 4625 via WinCollect parses to normalized username and sourceip, a failed-logon QID name and an authentication-failure category, with the raw payload retained. In AQL you read those through QIDNAME, CATEGORYNAME and LOGSOURCENAME functions. Payloads matching no DSM mapping land as unknown or stored events — SIM Generic — searchable by payload but invisible to category rules. The unknown rate per log source is therefore a parsing-health metric: vendor format changes show up there first, before your rules silently stop firing. Watch it on the source-health dashboard from day one.",
        f"{G} §4 + {COMMON} §B", purpose="4625 → normalized fields + QID + category")
    import re as _re
    sec4625 = X.section(G, "The 4625 example")
    toks = _re.findall(r"`([^`]+)`", sec4625)
    assert {"username", "sourceip"} <= set(toks), toks
    field_lines = [t for t in toks if t in ("username", "sourceip") or t.startswith(("QIDNAME", "CATEGORYNAME", "LOGSOURCENAME"))]
    code4625 = "\n".join(field_lines) + "\n-- raw payload retained alongside"
    T.code_panel(s, "AQL field readers · ibm-qradar.md §4", code4625,
                 T.MARGIN, T.CONTENT_Y + 0.15, 7.0, 3.3, size=13.5)
    cx = T.MARGIN + 7.4
    T._box(s, cx, T.CONTENT_Y + 0.15, T.CONTENT_W - 7.4, 3.3, radius=0.06)
    T._text(s, cx + 0.25, T.CONTENT_Y + 0.35, T.CONTENT_W - 7.9, 0.5, "Parsing health", size=18, color=T.ACCENT, bold=True)
    T._text(s, cx + 0.25, T.CONTENT_Y + 0.9, T.CONTENT_W - 7.9, 2.3,
            "Unknown / “SIM Generic” events are invisible to category rules.\n\nUnknown-rate per log source = parsing-health metric.",
            size=16, line_spacing=1.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 1.0,
            "Rules test categories (“any authentication failure”), not vendor codes — detections survive vendor swaps.",
            size=17, color=T.MUTED)

    # 12 — Big ideas
    s = T.content_slide(prs, "Two big ideas: properties and hierarchy", SHORT, nxt(), TOTAL,
        "Fields the DSM misses become custom properties in the DSM Editor, and the critical choice is optimization. Optimized properties parse at ingest into stored fields: fast and rule-usable, but they cost ingest CPU and storage and only help new events. Non-optimized properties extract at search time: free and retroactive, but slow at scale. Prototype non-optimized, promote once production rules depend on it. The network hierarchy declares which ranges are local and how they nest; local-versus-remote tests, flow direction and magnitude context derive from it. A stale hierarchy calls your VPN pool an external attacker. Build it from IPAM and treat it as detection content.",
        f"{G} §4")
    T.card_grid(s, [
        ("Custom properties", "Optimized = ingest-time, stored, rule-usable (new events only) · Non-optimized = search-time, free, retroactive, slow. Prototype → promote."),
        ("Network hierarchy", "Local/remote, L2R/R2L flow direction, offense naming and magnitude derive from it. “A stale hierarchy calls your VPN pool an external attacker.”"),
    ], cols=2, h=3.6)

    # 13–18 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: parsing and normalization in QRadar", SHORT, nxt(), TOTAL,
        "Two jobs happen to every event before any rule sees it. Parsing cuts the raw payload into fields — this is the account, that is the source address, this is the result. Normalization gives those fields shared meaning: the account lands in the normalized username field, the address in sourceip, and the event type maps through the QID map to a low-level category rolling up to a high-level category. In QRadar the DSM does both jobs: it is the parser package plus the QID map for one source type. A field the DSM misses becomes a custom property in the DSM Editor — optimized properties are parsed at ingest and usable in rules but apply only to new events, while non-optimized ones parse at search time, work on history, and are slow. And an event matching no DSM mapping lands as unknown, searchable by payload but invisible to category rules. Why it matters: rules test categories — any authentication failure — instead of vendor codes, so one rule covers one behaviour across vendors and survives a vendor swap.",
        f"{G} §4 + {COMMON} §B", purpose="DSM = parser + QID map")
    T.flow(s, ["Raw payload", "DSM parses", "Normalized fields", "QID → category", "Rule / AQL"],
           y=T.CONTENT_Y + 0.25, active=2, alt="From raw payload through DSM parsing and normalization to rules")
    T.bullets(s, [
        ("Parse — ", "cut fields faithfully first (house rule: parsing before normalization); preserve the raw payload."),
        ("Normalize — ", "every vendor's “failed logon” gets the same QRadar label (a QID); QIDs roll up into categories such as Authentication. Rules test the category, so a vendor swap doesn't break them."),
        ("Custom property — ", "a field the DSM misses, extracted in the DSM Editor; optimized = parsed at ingest, rule-usable, new events only; non-optimized = search-time, works on history, slow (U2's ProcessCommandLine)."),
        ("Unknown — ", "no DSM mapping → “SIM Generic”: searchable by payload, invisible to category rules. A vendor format change can jump SIM Generic from 0.1% to 40% overnight — that jump is the alarm."),
        ("Context — ", "hierarchy labels 203.0.113.9 remote (not VPN pool); relevance from asset weight. Enrichment = hierarchy + asset + reference data."),
    ], y=T.CONTENT_Y + 2.05, size=16.5, gap=5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 5.05, T.CONTENT_W, 0.4,
            "Why it matters: one rule per behaviour — test the category, not the vendor code, and the detection survives a vendor swap.",
            size=16, color=T.MUTED)

    _, brows = X.md_table(COMMON, "B. Parsing and normalization", 0)
    bmap = {clean(r[0]): clean(r[2]).replace("*", "") for r in brows}
    s = T.content_slide(prs, "DSM walkthrough: raw syslog to normalized event", SHORT, nxt(), TOTAL,
        "Walk the Night Shift 4625 through the DSM, fact by fact — the table is the common-concepts mapping, QRadar column. The event kind becomes a QID for Windows Security 4625 rolling up to the Authentication category. The account, svc-backup, lands in normalized Username. The source address, 203.0.113.9, lands in Source IP. The failure result is carried by the low-level category — a login-failure category rolling up to Authentication, exact names vary by DSM so verify in your console — not by a vendor code your rule must memorise. The host, SRV-BACKUP01, is the log source. And the vendor ID is not thrown away: the QID plus the retained raw payload keep the original evidence. In AQL you read these back with QIDNAME, CATEGORYNAME and LOGSOURCENAME. Why it matters: U1 tests the authentication-failure category with username and sourceip — it never needs to know the vendor called this event 4625.",
        f"{COMMON} §B + {G} §4", purpose="one 4625, fact by fact")
    T.table(s, ["Fact", "In this event", "QRadar normalized"],
            [["Event kind", "failed Windows logon", bmap["Event kind"]],
             ["Account", "svc-backup", bmap["Account"]],
             ["Source IP", "203.0.113.9", bmap["Source IP"]],
             ["Result", "failure", bmap["Result"]],
             ["Host", "SRV-BACKUP01", bmap["Host"]],
             ["Vendor ID kept?", "4625", bmap["Vendor ID kept?"]]],
            col_widths=[1.3, 1.6, 2.6], font=14, header_font=14.5, row_h=0.58,
            alt="The 4625 event mapped fact by fact into QRadar normalized fields")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 1.0,
            "Read back in AQL: QIDNAME(qid) · CATEGORYNAME(category) · LOGSOURCENAME(logsourceid) — raw payload retained alongside.\nWhy it matters: U1 tests category + username + sourceip; the vendor code 4625 is evidence, not logic.",
            size=16.5, line_spacing=1.2)

    u1aql_c = X.first_code(G, "U1 — Brute force")
    s = T.content_slide(prs, "AQL anatomy: U1 line by line", SHORT, nxt(), TOTAL,
        "Read U1's AQL top to bottom. SELECT names what comes back: username, sourceip, and a count of events aliased as failures. FROM events reads stored Ariel events — what systems reported — not flows. WHERE filters on the normalized category with CATEGORYNAME matching authentication failure, so the query is vendor-code free. GROUP BY username and sourceip collapses events into one row per account-and-source pair. HAVING keeps only pairs with at least ten failures in the 24-hour scan — a candidate list, not the building block's ten-in-ten-minutes test; a user with ten typos spread over a day matches here. ORDER BY puts the worst pair first, and LAST 24 HOURS bounds the scan: bound time first is the performance rule. Why it matters: this query calibrates thresholds retrospectively, but AQL has no join across event sets — the sequence, success after failures, lives in the CRE rule, and a saved AQL search is not a rule.",
        f"{G} §5 U1 + §9", purpose="SELECT · FROM · WHERE · GROUP BY · HAVING · time window")
    T.code_panel(s, "AQL · ibm-qradar.md §5 U1", u1aql_c,
                 T.MARGIN, T.CONTENT_Y + 0.1, 7.2, 3.4, size=13.5)
    T.bullets(s, [
        ("SELECT — ", "fields + COUNT(*) AS failures."),
        ("FROM events — ", "stored Ariel events, not flows."),
        ("WHERE — ", "category filter, vendor-code free."),
        ("GROUP BY — ", "one row per username + sourceip."),
        ("HAVING ≥ 10 — ", "≥10 per pair in 24 hours, not in 10 minutes — candidates only; the 10-minute window lives in the building block."),
        ("LAST 24 HOURS — ", "bound time first; worst pair first."),
    ], x=T.MARGIN + 7.6, y=T.CONTENT_Y + 0.15, w=4.5, size=15.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, 7.2, 1.3,
            "Sample in: 14× 4625-class events, svc-backup from 203.0.113.9, 02:10–02:13 → one row: svc-backup · 203.0.113.9 · failures 14.\nWhy it matters: AQL calibrates; the CRE sequence test detects (AQL has no JOIN across event sets — §5). A saved search is not a rule.",
            size=16.5, line_spacing=1.2)
    chip(s)

    s = T.content_slide(prs, "Correlation: from events to offenses", SHORT, nxt(), TOTAL,
        "Correlation is where event volume becomes incidents. The Custom Rules Engine evaluates rules in real time; a rule is tests plus responses. Building blocks are reusable test groups with no response — vocabulary that many rules share. An offense is the container a rule response creates, indexed on one chosen field; later firings with the same index value contribute to that offense instead of paging again. Night Shift, step by step: fourteen failed logons for svc-backup from 203.0.113.9 between 02:10 and 02:13 satisfy the building block — at least ten failures, same source IP and username, ten minutes. The success at 02:13 completes the sequence test. The rule responds with one offense indexed on source IP, because the attacker infrastructure is the pivot: one IP brute-forcing three accounts should be one offense, not three. Fifteen events, one offense, one story.",
        f"{G} §5 + §6", purpose="14 fails + 1 success → 1 offense, not 15 alerts")
    T.flow(s, ["14 failed logons\n02:10–02:13", "BB: ≥10 in 10m\nsame IP + user", "Success\n02:13", "Sequence rule\nfires", "1 offense\non 203.0.113.9"],
           y=T.CONTENT_Y + 0.25, alt="Correlation: fourteen failures and a success become one offense")
    T.bullets(s, [
        ("CRE — ", "the Custom Rules Engine: real-time tests + responses over events and flows; AQL searches history, CRE decides now."),
        ("Building block — ", "reusable tests, no response. Fix the definition once; every referencing rule improves."),
        ("Offense — ", "one ticket per thing (here, the attacker IP). More alerts about the same IP are added to it instead of paging again."),
        ("Indexed on source IP — ", "the attacker infrastructure is the pivot: one IP guessing three accounts = one offense — each account must still trip the ≥10 block; a spray needs a distinct-user count instead."),
    ], y=T.CONTENT_Y + 2.05, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: correlation turns 15 events into one incident an analyst can work — volume becomes a story.",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "The offense lifecycle and magnitude", SHORT, nxt(), TOTAL,
        "An offense moves open, to assigned or follow-up, to closed with a closing reason — false positive, benign true positive, confirmed incident. Related offenses chain: same host, same user, one story. Magnitude orders the queue: severity, how bad the behaviour is; credibility, how much the source is trusted; relevance, how much the target matters — combined on a zero-to-ten scale, escalating at eight or above. Work Night Shift's U1 offense: severity high, because guessing was followed by success; credibility high, tuned Windows events rather than raw syslog; relevance high, a privileged service account on the backup server. Magnitude eight — top of the queue, escalated. Magnitude is an ordering, not a probability, and setting everything to maximum destroys the signal. Close reasons are data: false-positive-by-rule counted weekly is your tuning backlog, fixed in the building block or a guard — disabling the rule is not on the list.",
        f"{G} §6 + §12", purpose="magnitude combines severity, credibility, relevance (0–10)")
    T.chevrons(s, ["Open", "Assigned / follow-up", "Investigate (chained)", "Close with reason"],
               y=T.CONTENT_Y + 0.15, active=2, alt="The offense lifecycle")
    T.card_grid(s, [
        ("Severity — how bad", "Guessing followed by success (U1 sequence) rates high; a lone failure would not."),
        ("Credibility — trust", "How much the source is trusted: tuned Windows/EDR events outrank raw syslog. Set honestly — everything at max destroys the signal."),
        ("Relevance — target", "How much the target matters: svc-backup is privileged; SRV-BACKUP01 is the backup server. A DC outranks a test VM."),
    ], cols=3, y=T.CONTENT_Y + 1.6, h=2.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.1, T.CONTENT_W, 1.2,
            "Night Shift U1: high severity, credibility, relevance → magnitude 8 → escalate (≥8). An ordering, not a probability.\nWhy it matters: magnitude puts the offense that matters first; honest close reasons (FP / benign TP / confirmed) make next week's queue shorter. Tuning order: slide 26 (§6).",
            size=17, line_spacing=1.2)

    _, refrows = X.md_table(G, "7. Threat intelligence", 0)
    s = T.content_slide(prs, "Reference sets and maps: TI that rules can use", SHORT, nxt(), TOTAL,
        "Threat intelligence only helps if rules can test it. Reference data is QRadar's named, maintained lists that rule tests and AQL check membership against. A set is a list of values — the U3 pattern: TI Malicious IPs holds known-bad addresses, each entry carrying a TTL, thirty days for curated command-and-control, shorter for noisy feeds. The U3 rule tests destination IP in the set, destination not local, source not a research host — and responds with an offense indexed on the internal source. Night Shift at 02:19: SRV-BACKUP01 flows to 203.0.113.66 on port 443, the destination added to the set three days earlier with a thirty-day TTL — one offense on the internal host; repeat flows contribute, they do not re-page. Maps add context: user to department, user to known IPs, user to department plus manager plus location. Discipline keeps it honest: every set gets an owner, a TTL rationale and a named consumer, and orphans are deleted quarterly — stale entries are false positives waiting to happen.",
        f"{G} §7 + §5 U3", purpose="named lists rules test membership against")
    T.table(s, ["Type", "Shape", "Use"], [[clean(c) for c in r] for r in refrows],
            col_widths=[1.2, 1.6, 2.6], y=T.CONTENT_Y + 0.05, font=14, header_font=14.5, row_h=0.55,
            alt="QRadar reference data types: set, map, map of sets, table")
    T.bullets(s, [
        ("U3 worked: ", "02:19 flow SRV-BACKUP01 → 203.0.113.66:443; destination in TI: Malicious IPs (3d old, TTL 30d) → one offense."),
        ("AQL reads the same lists: ", "REFERENCESETCONTAINS('TI: Malicious IPs', destinationip) — retro-check new feeds."),
        ("Discipline: ", "owner + TTL rationale + named consumer per set; delete orphans quarterly."),
    ], y=T.CONTENT_Y + 2.9, size=17, gap=5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 5.0, T.CONTENT_W, 0.4,
            "Why it matters: update the list once; every rule and hunt sees it — indicators in data, not rules.",
            size=16.5, color=T.MUTED)

    # 19 — Divider Part 3
    divider(prs, nxt, 3, "Part 3 — Detection",
            "What you will learn: CRE anatomy, then U1, U2 and U3 as building blocks plus rules.",
            "Part three is detection. Two halves analysts confuse: CRE rules decide suspicion in real time and create offenses, while AQL searches stored Ariel data — a saved AQL search is not a rule. We will cover CRE anatomy, then the three shared detections. U1 pairs a threshold building block with a sequence rule. U2 starts by extracting the command line as a custom property. U3 matches destinations against a TTL'd reference set. All three are syntax-reviewed, not console-tested, and technique IDs follow the ATT&CK v20 pin.",
            f"{G} §5")

    # 20 — CRE anatomy
    s = T.content_slide(prs, "CRE anatomy: blocks are vocabulary", SHORT, nxt(), TOTAL,
        "The Custom Rules Engine evaluates event, flow, common and offense rules. A rule is tests plus responses. Test families in constant use: field and category tests, threshold tests counting the same field in a window, sequence tests where A is followed by B, reference-data tests, and stateful or absence-style tests. Building blocks are reusable test groups with no response — QRadar's macros. Blocks are vocabulary, rules are sentences: fix a definition in one block and every referencing rule improves. Responses create or contribute to an offense with a chosen indexing field. Disabling all responses except dispatch event is shadow mode — use it for every new rule's first week.",
        f"{G} §5 (CRE anatomy)")
    T.quote(s, "Building blocks are vocabulary, rules are sentences.", T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, size=24)
    T.card_grid(s, [
        ("Tests", "Field/category · threshold · sequence · reference-data · stateful/absence-style."),
        ("Building blocks", "Reusable tests, no response. Fix once, improve every rule that references the block."),
        ("Responses", "Offense with chosen indexing field · dispatch event · reference data · notify · SOAR escalation."),
        ("Shadow mode", "“Dispatch event only”: logic runs, results searchable, nobody paged."),
    ], cols=4, y=T.CONTENT_Y + 1.5, h=2.85)
    chip(s)

    # 21 — U1 spec + AQL
    u1aql = X.first_code(G, "U1 — Brute force")
    assert len(u1aql.split("\n")) <= 18
    s = T.content_slide(prs, "U1: brute force → success (T1110.001)", SHORT, nxt(), TOTAL,
        "U1 is a building block plus a sequence rule. The block, BB Auth N Failed Logons, tests the authentication-failure category family with a threshold of ten events sharing source IP and username in ten minutes. The rule requires that block followed by an authentication success with the same pair within ten minutes, guarded against known auth-noise sources. The response creates an offense indexed on source IP, because the attacker infrastructure is the pivot: one IP brute-forcing three accounts should be one offense, not three. The AQL version calibrates thresholds retrospectively; AQL has no join across event sets, hence the sequence test in the rule.",
        f"{G} §5 U1", purpose="BB + sequence rule · offense indexed on source IP")
    T.card_grid(s, [
        ("BB:Auth: N Failed Logons (10 in 10m)", "Auth-failure category · ≥10 events · same source IP + username · 10 minutes · no offense response."),
        ("Rule: Auth: Brute Force Then Success", "Block followed by success, same IP + username, 10m · guard BB:FalsePositive · offense indexed on source IP, severity high."),
    ], cols=2, y=T.CONTENT_Y + 0.1, h=2.15)
    T.code_panel(s, "AQL hunt · ibm-qradar.md §5 U1", u1aql,
                 T.MARGIN, T.CONTENT_Y + 2.5, T.CONTENT_W, 2.35, size=13.5)
    chip(s)

    # 22 — U1 io
    s = T.content_slide(prs, "U1: sample in, expected out", SHORT, nxt(), TOTAL,
        "Sample input: twelve 4625-class events for svc-backup from 203.0.113.9 in four minutes, then one 4624-class success from the same pair. Expected output: one offense on 203.0.113.9 containing the success plus the contributing failures, with magnitude elevated by the sequence. False positives are stale saved credentials retrying then succeeding, service accounts with rotated passwords, and NAT or VPN egress aggregating users — grouping on username plus source mitigates that last one. Tuning: threshold ten to fifteen, window ten to thirty minutes for slow guessing, a privileged-account variant at five, and exclusions inside the block, never by disabling the rule.",
        f"{G} §5 U1")
    T.card_grid(s, [
        ("In", "12× 4625-class events, svc-backup from 203.0.113.9 in 4 min, then one 4624-class success."),
        ("Out", "One offense on 203.0.113.9: success + contributing failures, magnitude elevated by the sequence."),
        ("False positives", "Stale saved credentials · rotated service-account passwords · NAT/VPN aggregation."),
        ("Tuning knobs", "Threshold 10→15 · window 10m→30m · privileged variant at 5 · exclude in the block, never disable."),
    ], cols=4, h=3.4)
    chip(s)

    # 23 — U2
    u2 = X.first_code(G, "U2 — Shadow-copy")
    s = T.content_slide(prs, "U2: shadow-copy deletion (T1490)", SHORT, nxt(), TOTAL,
        "U2 is a single-event detection, but first you must extract the command line, because many Windows DSMs do not normalize it. Step one creates the ProcessCommandLine custom property in the DSM Editor, optimized, because a production rule test depends on it — and optimized properties apply only to events after deployment. Step two builds BB Process Shadow Copy Deletion matching vssadmin, wmic, bcdedit and Win32 ShadowCopy patterns, guarded against backup admins. Step three is the rule: an offense indexed on destination IP, the host at risk, severity critical, with the host added to a ransomware-suspects watchlist for seven days. Sample input is svc-backup on SRV-BACKUP01 running vssadmin delete shadows.",
        f"{G} §5 U2", purpose="Extract first, then block, then rule indexed on destination IP")
    T.code_panel(s, "Custom property · ibm-qradar.md §5 U2", u2,
                 T.MARGIN, T.CONTENT_Y + 0.1, 6.4, 2.2, size=13)
    T.bullets(s, [
        ("BB:Process: Shadow Copy Deletion ", "— one shared regex definition."),
        ("Rule indexed on destination IP ", "— the host at risk; severity critical."),
        ("Watchlist: Ransomware Suspects ", "TTL 7d; SOAR escalation."),
    ], x=T.MARGIN + 6.8, y=T.CONTENT_Y + 0.15, w=5.3, size=16, gap=7)
    import re as _re2
    u2sec = X.section(G, "U2 — Shadow-copy")
    m = _re2.search(r"`(\(vssadmin[^`]+)`", u2sec)
    assert m, "U2 regex not found in guide"
    T._text(s, T.MARGIN, T.CONTENT_Y + 2.7, T.CONTENT_W, 1.6,
            f"Regex (guide §5 U2): {m.group(1)}\nSample: Sysmon 1, svc-backup on SRV-BACKUP01, vssadmin.exe Delete Shadows /all /quiet → one critical offense on the host IP.",
            size=16.5, color=T.MUTED, line_spacing=1.25)
    chip(s)

    # 24 — U3
    u3 = X.first_code(G, "U3 — Outbound")
    s = T.content_slide(prs, "U3: connection to a known-bad IP (T1071)", SHORT, nxt(), TOTAL,
        "QRadar U3 is an IP match. Step one is the reference set TI Malicious IPs, with per-feed TTL — thirty days for curated C2, shorter for noisy feeds — populated by feeds or APIs, never hand-maintained. Step two is a common rule: destination IP in the set, destination not local per the network hierarchy, guarded against TI research hosts. The response indexes the offense on source IP, the internal host to contain, severity high, and adds the source to a TI-contact watchlist for twenty-four hours. Sample input: 10.0.5.23 to 203.0.113.66 on port 443, the destination added three days ago with a thirty-day TTL. Repeat flows contribute; they do not re-page.",
        f"{G} §5 U3", purpose="Reference set + TTL · offense indexed on source IP")
    T.code_panel(s, "AQL equivalent · ibm-qradar.md §5 U3", u3,
                 T.MARGIN, T.CONTENT_Y + 0.1, 7.4, 3.0, size=13.5)
    T.bullets(s, [
        ("Set: TI: Malicious IPs ", "— TTL per feed (30d curated C2)."),
        ("Guard: ", "destination not local; research hosts excluded."),
        ("Indexed on source IP ", "— the internal host to contain."),
        ("FPs: ", "shared-hosting/CDN IPs, sinkholes, stale entries — TTL is the fix."),
    ], x=T.MARGIN + 7.8, y=T.CONTENT_Y + 0.15, w=4.3, size=16, gap=7)
    chip(s)

    # 25 — Divider Part 4
    divider(prs, nxt, 4, "Part 4 — Operations",
            "What you will learn: offense indexing, magnitude, TI, UEBA, AQL hunts and SOAR.",
            "Part four is operations. The centre is the offense: indexing decides what one offense is about, and magnitude — relevance plus severity plus credibility — orders triage. Then threat intelligence through reference data with TTLs, honest UEBA limits including a divested product you must not build on, AQL hunting with three starter hunts, and QRadar SOAR as a separate on-premises product. The tuning order matters throughout: disabling the rule is never on the list.",
            f"{G} §6–§11")

    # 26 — Offenses & magnitude
    s = T.content_slide(prs, "Offense indexing is the design decision", SHORT, nxt(), TOTAL,
        "A rule response creating an offense indexes it on one field; later firings with the same index value contribute instead of creating new offenses. Index on source IP for attacker-infrastructure stories, destination or host for assets at risk, username for account compromise across hosts. Wrong indexing is QRadar's most common design error, so ask per rule: if this fires fifty times in an hour, what single thing should one offense be about? Magnitude combines relevance, severity and credibility on a zero-to-ten scale; it is an ordering, not a probability. Tuning runs in order — read the events, fix the block, add a guard, check hierarchy and indexing, shadow-mode, annotate. Disabling the rule is not on the list.",
        f"{G} §6")
    T.quote(s, "If this fires 50 times in an hour, what single thing should one offense be about?",
            T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, size=23)
    T.card_grid(s, [
        ("Indexing", "Source IP = attacker story (U1) · destination/host = asset at risk (U2) · username = account compromise."),
        ("Magnitude 0–10", "Relevance + severity + credibility. An ordering, not a probability. Escalate at ≥ 8."),
        ("Tuning order", "Read events → fix block → FP guard → hierarchy/indexing → shadow a week → annotate. “Disable the rule” is not on it."),
    ], cols=3, y=T.CONTENT_Y + 1.55, h=3.2)

    # 27 — TI + UEBA
    s = T.content_slide(prs, "Threat intelligence and UEBA, honestly", SHORT, nxt(), TOTAL,
        "Threat intelligence has three consumption paths: reference sets via API, the Threat Intelligence app with STIX and TAXII feeds, and IBM X-Force feeds — but X-Force Threat Intelligence was divested in 2024 with a 31 August 2026 end-of-life date, so verify current status before building on it. Reference data — sets, maps, maps of sets, tables — is the substrate, and TTLs keep indicators honest. For UEBA, separate two stories: QRadar Advisor with Watson was divested with the same end-of-life date; do not build new workflows on it. The UBA app risk-scores users, but identity reconciliation is a prerequisite and scores never page alone.",
        f"{G} §7–§8")
    T.card_grid(s, [
        ("Threat intelligence", "3 paths: reference sets · TI app (STIX/TAXII) · X-Force (divested, EOL 31 Aug 2026 †). Reference data: set / map / map-of-sets / table, all with TTL."),
        ("UEBA", "Advisor with Watson: divested, EOL 31 Aug 2026 — do not build new workflows on it. UBA app risk-scores users (verify current); scores order triage, never page alone."),
    ], cols=2, h=3.4)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 3.75)

    # 28 — Hunting
    anatomy = X.first_code(G, "AQL anatomy")
    hunts = hunts_pick(X.first_code(G, "Six hunts to start with"), ["H2", "H5", "H6"])
    s = T.content_slide(prs, "Hunting with AQL: H2, H5, H6", SHORT, nxt(), TOTAL,
        "AQL reads events, what systems reported, or flows, what talked to what and how much; a hunt needing both is two queries sharing a pivot, because AQL does not join the tables. Performance discipline: bound time first, filter on indexed fields before payload regex, prefer optimized properties. Three starter hunts are shown verbatim. H2 finds password spraying: one source, many distinct users. H5 finds beaconing: the same pair across many distinct hours. H6 scopes large outbound transfers for exfiltration. Save good hunts, and promote proven ones to rules in shadow mode first — a retro-hunt reveals a detection's true false-positive rate before it pages anyone.",
        f"{G} §9", purpose="AQL anatomy + three verbatim hunts")
    T.code_panel(s, "AQL anatomy · ibm-qradar.md §9", anatomy,
                 T.MARGIN, T.CONTENT_Y + 0.1, 5.6, 2.3, size=13)
    T.code_panel(s, "H2 · H5 · H6 · ibm-qradar.md §9", hunts,
                 T.MARGIN + 5.9, T.CONTENT_Y + 0.1, T.CONTENT_W - 5.9, 4.55, size=12.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 2.7, 5.6, 1.8,
            "Events = what systems reported.\nFlows = what talked to what, how much.\nBound time first; indexed fields before payload regex.",
            size=16, color=T.MUTED, line_spacing=1.25)
    chip(s)

    # 29 — SOAR
    s = T.content_slide(prs, "QRadar SOAR: a separate on-prem product", SHORT, nxt(), TOTAL,
        "IBM QRadar SOAR, of Resilient heritage, is a separate on-premises product: cases, playbooks and integrations. SaaS SOAR editions were divested and reached end of life on 14 April 2026; on-premises SOAR stayed with IBM. Confusing the two is the most common QRadar planning error since 2024. The flow runs rule response to offense, magnitude-based escalation to a case, playbook enrichment, analyst approval for containment, and a closure reason that feeds SIEM tuning. In the U2 sketch, magnitude eight or above escalates; the playbook presents one approval — isolate host — with a fifteen-minute SLA. Automate enrichment, gate isolation, never auto-close a ransomware-precursor case.",
        f"{G} §11")
    T.flow(s, ["Rule response", "Offense", "Magnitude escalation", "Case", "Playbook enriches", "Approval → containment"],
           y=T.CONTENT_Y + 1.0, active=3, alt="QRadar SOAR escalation flow")
    T.bullets(s, [
        ("On-prem SOAR stayed with IBM; ", "SaaS SOAR reached EOL 14 Apr 2026."),
        ("U2 sketch: ", "magnitude ≥ 8 escalates; one approval — isolate host — 15-minute SLA."),
        ("Closure reasons feed SIEM tuning ", "(§6) — the loop closes."),
    ], y=T.CONTENT_Y + 3.1, size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.12)

    # 30 — Divider Part 5
    divider(prs, nxt, 5, "Part 5 — Night Shift",
            "What you will learn: four offenses chaining into one incident, contained in order.",
            "Part five replays Night Shift with canonical facts. At 02:10 brute force against svc-backup begins from 203.0.113.9; fourteen failures land by 02:13, then a success. The U1 offense fires at 02:14 with magnitude eight. LSASS access chains in at 02:16, U2 fires at 02:17, and U3 confirms egress to 203.0.113.66 at 02:19. Watch indexing and chaining do their work: four offenses, one incident.",
            f"{G} §12")

    # 31 — Timeline
    s = T.content_slide(prs, "Night Shift timeline", SHORT, nxt(), TOTAL,
        "At 02:14 the U1 offense is indexed on 203.0.113.9 with magnitude eight — sequence severity, credible sources, a privileged account on the backup server. Events show fourteen failures from 02:10 to 02:13, then success at 02:13 against SRV-BACKUP01, and the hierarchy correctly labels the source remote, not VPN pool. At 02:16 the LSASS offense chains in on the host, linked by shared host and user, and magnitude rises. At 02:17 U2 fires critical. At 02:19 U3 confirms the flow to 203.0.113.66 on port 443, and H6 shows 2.3 megabytes out — staging volume, not bulk exfiltration.",
        f"{G} §12")
    T.timeline(s, [
        ("02:10", "Brute force begins: 203.0.113.9 → svc-backup"),
        ("02:13", "14th failure, then a successful logon"),
        ("02:14", "U1 offense, magnitude 8"),
        ("02:16", "LSASS offense chains in (SRV-BACKUP01)"),
        ("02:17", "U2: vssadmin delete shadows, critical"),
        ("02:19", "U3: flow to 203.0.113.66:443 · H6: 2.3 MB"),
    ], y=T.CONTENT_Y + 1.7, alt="Night Shift timeline in QRadar")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.2, T.CONTENT_W, 0.9,
            "Host SRV-BACKUP01 (10.0.5.23) · attacker 203.0.113.9 · 14 failures 02:10–02:13 · success 02:13.",
            size=17, color=T.MUTED)

    # 32 — Pivots, containment, closure
    pivot = X.first_code(G, "12. Worked investigation")
    s = T.content_slide(prs, "Night Shift: pivots, containment, closure", SHORT, nxt(), TOTAL,
        "Pivots run on username svc-backup over seven days — normally it authenticates only from the backup server, so tonight is the sole anomaly — and on process creations since 02:00 on the host. Containment one disables and resets svc-backup through SOAR approval: a guessed service-account password is compromised until rotated everywhere. Containment two isolates SRV-BACKUP01 and adds 203.0.113.9 to Blocklist Perimeter with a thirty-day TTL, so perimeter enforcement and future contact offenses trigger from reference data. H6 shows 2.3 megabytes out pre-isolation: staging, not bulk exfiltration. Closure: offenses closed confirmed incident, the privileged U1 variant lowered to five, H8 scheduled weekly. Four offenses, one chained incident.",
        f"{G} §12")
    T.code_panel(s, "Pivot AQL · ibm-qradar.md §12", pivot,
                 T.MARGIN, T.CONTENT_Y + 0.1, 6.6, 2.1, size=13)
    T.metric_cards(s, [
        ("8", "U1 magnitude", "sequence + credible sources"),
        ("2.3 MB", "H6 outbound", "staging, not bulk exfiltration"),
        ("30d", "Blocklist TTL", "203.0.113.9 → Blocklist: Perimeter"),
    ], y=T.CONTENT_Y + 2.5, h=1.85)
    T._text(s, T.MARGIN + 6.95, T.CONTENT_Y + 0.2, T.CONTENT_W - 6.95, 2.0,
            "Contain 1: disable/reset svc-backup (SOAR approval).\nContain 2: isolate SRV-BACKUP01 + Blocklist TTL 30d.\nClose: confirmed incident — contained; privileged U1 variant → 5.",
            size=16, line_spacing=1.25)
    chip(s)

    # 33 — Roadmap + pitfalls + register + migration (merged)
    s = T.content_slide(prs, "Roadmap, pitfalls, accuracy register, migration", SHORT, nxt(), TOTAL,
        "The roadmap runs eight weeks: Phase 0 settles the on-premises track, tenancy, naming and EPS sizing on peaks; Phase 1 lands tier-one sources with parsing validated; Phase 2 builds core building blocks and shadow-modes U1 to U3; Phase 3 promotes rules and wires TI feeds; Phase 4 adds SOAR escalation and reporting. Top pitfalls: four hundred offenses for one spray means wrong indexing; a brute-force rule that never fires means coalescing or category misses; AQL timeouts mean unbounded non-optimized regex; an external attacker that is your VPN means a stale hierarchy. The accuracy register repeats the ownership facts from slide two. Migration exports detection ideas, reference data with TTLs and tuning history — syntax is cheap to rewrite; knowing why threshold ten is not.",
        f"{G} §13–§15 + Things that change")
    T.chevrons(s, ["Phase 0 · Wk 0\nDecisions", "Phase 1 · Wk 1–2\nFoundations", "Phase 2 · Wk 3–4\nBlocks + shadow", "Phase 3 · Wk 5–6\nHarden + TI", "Phase 4 · Wk 7–8\nSOAR + reporting"],
               y=T.CONTENT_Y + 0.3, active=4, alt="QRadar implementation phases 0 to 4")
    T.table(s, ["Pitfall / register", "Fix / fact"],
            [["400 offenses for one spray", "Re-index on source IP (§6)"],
             ["Brute-force rule never fires", "Coalescing/count semantics; validate blocks on real payloads"],
             ["AQL timeouts · “external” = your VPN", "Bound time, optimize hot properties · IPAM-tied hierarchy reviews"],
             ["Accuracy register", "SaaS sold 4 Sep 2024; EOL 14 Apr / 31 Aug 2026; IBM retains on-prem SIEM + SOAR; 7.5.x target, 7.6.0 reported"],
             ["Migration one-liner", "Export ideas, TTL'd reference data, tuning history — thresholds carry the knowledge"]],
            col_widths=[1.9, 3.1], y=T.CONTENT_Y + 1.85, font=13.5,
            alt="QRadar pitfalls, accuracy register and migration")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 34 — Interview + closing
    s = T.content_slide(prs, "Interview angles and closing", SHORT, nxt(), TOTAL,
        "Practise these aloud. Offense versus alert? An offense is an indexed, magnitude-scored container: repeat firings contribute to one offense instead of paging repeatedly, and related offenses chain into one incident. Building block versus rule? A block is reusable tests with no response; a rule adds responses — blocks are vocabulary, rules are sentences. You inherit two thousand open offenses — first week? Triage by magnitude and age, close stale noise with honest reasons, fix top noisy rules at block level, verify hierarchy and source health, and re-index fragmenters. Never mass-close without reasons: you would delete the tuning evidence. Then practise with the QRadar rule pack, ten implementations.",
        f"{G} §5–§6, §15 + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Q: Offense vs alert?", "Indexed, magnitude-scored container: repeats contribute, related offenses chain into one incident."),
        ("Q: Building block vs rule?", "Block = reusable tests, no response. Rule adds responses. Blocks are vocabulary, rules are sentences."),
        ("Q: Inherit 2,000 offenses?", "Triage by magnitude/age, honest closing reasons, fix blocks, verify hierarchy, re-index. Never mass-close."),
    ], cols=3, y=T.CONTENT_Y + 0.1, h=2.0)
    T.card_grid(s, [
        ("Repo", "soc-siem-fundamentals (Mitigating-attack). Guide: ibm-qradar.md. Licence: MIT."),
        ("Go deeper", "rules/ibm-qradar.md (10 QRadar implementations). Next: Deck 04 FortiSIEM."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md."),
        ("Interview angle", "“Building block vs rule?” — practise the §5 answer aloud."),
    ], cols=4, y=T.CONTENT_Y + 2.45, h=2.1)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.8, T.CONTENT_W, 0.5,
            "Sister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=15, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
