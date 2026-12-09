"""Deck 04 — FortiSIEM: A SIEM That Knows What Things Are.

Outline: presentations/DESIGN.md §2.0 skeleton + Deck 04 table (33 slides;
skeleton slide 11 folded into slide 10, custom-parser slide kept in Part 2,
slides 12-17 are the Concepts, with examples expansion).
All numbers and code come from guides/siem-platforms/fortisiem.md at build
time (extract.py); speaker notes end with the source file + section.
Canonical Night Shift facts only (guide §12): attacker 203.0.113.9,
SRV-BACKUP01 (10.0.5.23), 14 failures 02:10-02:13, success 02:13.
"""
import sys, pathlib, re
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import theme as T
import extract as X

SHORT = "04 · FortiSIEM"
TOTAL = 33
G = "guides/siem-platforms/fortisiem.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def code_blocks(heading):
    sec = X.section(G, heading)
    return [m.group(2) for m in re.finditer(r"```(\w*)\n(.*?)```", sec, re.S)]


def wrap_code(code, width=96):
    """Reflow long extracted lines at spaces (content unchanged)."""
    out = []
    for ln in code.strip("\n").split("\n"):
        indent = ln[:len(ln) - len(ln.lstrip())]
        while len(ln) > width:
            cut = ln.rfind(" ", 0, width)
            if cut <= len(indent) + 2:  # no usable space: hard-break
                out.append(ln[:width])
                ln = indent + "  " + ln[width:]
            else:
                out.append(ln[:cut])
                ln = indent + "  " + ln[cut + 1:]
        out.append(ln)
    return "\n".join(out)


def divider(prs, n, part_no, title, learn, notes, source):
    s = T.content_slide(prs, title, SHORT, n, TOTAL, notes, source)
    T._text(s, T.W - T.MARGIN - 4.2, 2.1, 4.2, 2.2, f"{part_no:02d}", size=110,
            color=T.SURFACE_ALT, bold=True, align=PP_ALIGN.RIGHT)
    T._text(s, T.MARGIN, 2.55, 8.5, 0.4, f"PART {part_no}", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN, 3.05, 9.0, 1.2, learn, size=21, color=T.MUTED, line_spacing=1.2)
    return s


def chip(slide, text, y=T.CONTENT_Y + 4.85, caution=False):
    col = T.CAUTION if caution else T.ACCENT
    sp = T._box(slide, T.MARGIN, y, 6.4, 0.4, fill=T.BG, line=col, line_w=1.25, radius=0.5)
    T._text(slide, T.MARGIN + 0.15, y + 0.06, 6.2, 0.3, text, size=12, color=col, bold=True)
    return sp


def two_col(slide, left_head, left_items, right_head, right_items, y=T.CONTENT_Y + 0.2, h=4.4):
    w = (T.CONTENT_W - 0.3) / 2
    T._box(slide, T.MARGIN, y, w, h, radius=0.05)
    T._box(slide, T.MARGIN + w + 0.3, y, w, h, fill=T.BG, line=T.BORDER, radius=0.05)
    T._text(slide, T.MARGIN + 0.25, y + 0.18, w - 0.5, 0.45, left_head, size=19, color=T.ACCENT, bold=True)
    T._text(slide, T.MARGIN + w + 0.55, y + 0.18, w - 0.5, 0.45, right_head, size=19, color=T.MUTED, bold=True)
    T.bullets(slide, left_items, x=T.MARGIN + 0.25, y=y + 0.75, w=w - 0.5, size=16.5, gap=8)
    T.bullets(slide, right_items, x=T.MARGIN + w + 0.55, y=y + 0.75, w=w - 0.5, size=16.5, gap=8)


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "04", "FortiSIEM: A SIEM That Knows What Things Are",
                  "CMDB-first detection · Supervisor / Worker / Collector · subpattern rules → incidents",
                  "Welcome to deck four. FortiSIEM's bet is that a SIEM should know what things are, not just what they did: discovery builds a CMDB of devices, topology and business services, and detections condition on that context. We will walk the same skeleton as the other platform decks — platform, data, detection, operations, the Night Shift incident, and adoption — and keep asking what the CMDB dependency costs when the inventory is wrong.",
                  f"{G} (intro, At a glance)")
    n = 1

    # 2 — Promise + agenda
    s = T.content_slide(prs, "The promise, in six parts", SHORT, nxt(), TOTAL,
        "By the end you will be able to explain how CMDB context turns ten failures anywhere into ten failures against a tier-one backup server, write the three shared detections as subpattern rules, and judge when auto-clear and discovery licensing help or hurt. This deck is one of 44 platform implementations counted separately from the 137 explained detections, and its technique tags are pinned to ATT&CK v20 like the rest of the repo.",
        f"{G} (intro) + presentations/DESIGN.md §2.0")
    T.quote(s, "“10 failures anywhere” becomes “10 failures against a tier-1 identity server.”",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=23)
    T.card_grid(s, [
        ("Part 1 · Platform", "Supervisor, Workers, Collectors; licensing mechanics; integration paths."),
        ("Part 2 · Data", "Event attributes, eventType, ph* stamps, CMDB enrichment, XML parsers."),
        ("Part 3 · Detection", "Subpattern anatomy, then U1, U2 and U3 with samples and tuning."),
        ("Part 4 · Operations", "Incidents, threat intel, UEBA, hunting and automation guardrails."),
        ("Part 5 · Night Shift", "The shared incident in FortiSIEM: High U1, Critical LSASS and U2, U3 egress."),
        ("Part 6 · Adopt", "Eight-week roadmap, pitfalls, things that change, migration and interview prep."),
    ], cols=3, y=T.CONTENT_Y + 1.7, h=3.3)

    # 3 — At a glance
    s = T.content_slide(prs, "FortiSIEM at a glance", SHORT, nxt(), TOTAL,
        "Three cards frame the platform. Deployment is on-premises appliances or virtual machines, public-cloud VMs, or FortiSIEM Cloud as a SaaS form. The data model is parsed event attributes plus an eventType normalization key, enriched at ingest from a discovered CMDB. Detection is GUI-built rules of subpatterns — filter, aggregation, group-by and time window — combined with AND, FOLLOWED_BY and NOT, generating incidents. Everything in this deck was verified against the FortiSIEM 7.6.x documentation, 7.6.1 at verification.",
        f"{G} (At a glance, §1 Versions)")
    T.metric_cards(s, [
        ("On-prem / cloud / SaaS", "Deployment", "Supervisor, Workers, Collectors; FortiSIEM Cloud †"),
        ("Attributes + CMDB", "Data model", "eventType key, ph* stamps, CMDB enrichment at ingest"),
        ("Subpattern rules", "Detection language", "filter + aggregation + group-by + window → incidents"),
    ], y=T.CONTENT_Y + 0.5, h=2.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.3, T.CONTENT_W, 1.3,
            "Verified against FortiSIEM 7.6.x documentation (7.6.1 at verification). Content updates ship separately from the platform version — check both numbers when a parser “doesn't exist”.",
            size=18, color=T.MUTED, line_spacing=1.2)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.5)

    # 4 — Shines / hurts
    s = T.content_slide(prs, "Where it shines, where it hurts", SHORT, nxt(), TOTAL,
        "FortiSIEM is a SIEM and an availability and performance monitor in one system, so log-source death and service death arrive in one console. Its differentiator is the CMDB, and native multi-tenancy in the Service Provider edition makes it popular with MSSPs; Fortinet estates get Security Fabric integration without extra plumbing. The hurts mirror the bet: stale discovery quietly degrades detection because rules trust the CMDB, GUI-first rules are harder to version-control than text, parser XML is thinly documented, and device licensing grows with discovery.",
        f"{G} (Where it shines / Where it hurts)")
    two_col(s, "Where it shines", [
        "SIEM + availability/performance monitor in one system",
        "CMDB: rules ask “on what, at what criticality, owned by whom?”",
        "Native MSSP multi-tenancy (Service Provider edition)",
        "Security Fabric integration for Fortinet estates",
    ], "Where it hurts", [
        "Stale CMDB quietly degrades detection quality",
        "GUI-first rules are harder to version-control",
        "Parser/rule XML thinly documented publicly",
        "Device licence grows with discovery (§2 trap)",
    ])

    # 5 — Divider Part 1
    divider(prs, nxt(), 1, "Part 1 — Platform",
            "Node roles, licensing mechanics and the four ways data arrives.",
            "Part one covers the platform itself: the four node types and where each function lives, how licensing is metered and where the discovery trap sits, and the integration mechanisms that feed the system. The placement question — Supervisor, Worker or Collector — answers most sizing questions, so we start there before touching a single detection. Keep the Enterprise versus Service Provider choice in mind throughout: it is made once, at install time, and shapes everything that follows in this deck.",
            f"{G} §1–§3")

    # 6 — Architecture
    s = T.content_slide(prs, "Architecture: four node types", SHORT, nxt(), TOTAL,
        "The Supervisor is the brain and front door: web GUI, CMDB, users and roles, rule definitions, incident management and cluster coordination. Workers scale out parsing, analytics, rule evaluation and query load, and in ClickHouse deployments also take storage roles. Collectors sit near sources: they receive syslog and agent traffic, run discovery and monitoring, parse and compress events, buffer through uplink drops and forward securely. Agents collect local logs and feed UEBA telemetry; agentless WMI, SSH or SNMP pull is the alternative.",
        f"{G} §1")
    T.flow(s, ["Sources\nagents / syslog / API", "Collector\ndiscovery, parsing, buffering",
               "Workers\nparsing, analytics, storage", "Supervisor\nGUI, CMDB, rules, incidents",
               "Analyst GUI\nIncident Explorer"],
           y=T.CONTENT_Y + 0.35, active=3, alt="FortiSIEM architecture flow")
    headers, rows = X.md_table(G, "1. Architecture", 0)
    T.table(s, ["Event storage backend", "Status", "Notes"],
            [[clean(r[0]), clean(r[1]), clean(r[2])] for r in rows],
            col_widths=[1.4, 1.8, 3.2], y=T.CONTENT_Y + 2.35, font=14, row_h=0.52,
            alt="FortiSIEM event storage backends")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.95, T.CONTENT_W, 0.5,
            "Enterprise vs Service Provider is an install-time, Phase 0 decision — expensive to revisit.",
            size=16.5, color=T.MUTED)

    # 7 — Licensing
    s = T.content_slide(prs, "Licensing: mechanics, never prices", SHORT, nxt(), TOTAL,
        "Licensing is not based on storage: you store and query what your hardware holds. The metered quantities are managed devices, aggregate events per second calculated over a rolling three-minute window, agent and UEBA add-ons, and the FortiGuard IOC subscription. Newer models — gigabytes per day, FortiSIEM Cloud units, MSSP pay-as-you-go — sit alongside classic device plus EPS, and every model here carries a verify-current flag. The discovery trap: point discovery at a large subnet and every device you manage consumes licence, so discover broadly and manage deliberately.",
        f"{G} §2")
    T.bullets(s, [
        ("Not storage-based: ", "store and query what your hardware holds."),
        ("Metered: ", "managed devices · aggregate EPS (rolling 3-minute window) · agents + UEBA add-ons · IOC subscription."),
        ("Newer models: ", "GB/day · FortiSIEM Cloud units · MSSP pay-as-you-go — mutually exclusive, all verify current."),
        ("Discovery trap: ", "discover broadly, manage deliberately — unmanaged discoveries don't break anything, managed ones bill."),
        ("Second trap: ", "performance jobs and debug logging can dwarf security EPS; measure by source category in week one."),
    ], size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.6)

    # 8 — Integration mechanisms
    headers, rows = X.md_table(G, "3. Integration mechanisms", 0)
    s = T.content_slide(prs, "Integration mechanisms", SHORT, nxt(), TOTAL,
        "FortiSIEM collects four ways: syslog push, agents, agentless pull over WMI, SSH, SNMP, JDBC and APIs, and flow. Because it is also a performance monitor, collection includes availability polling alongside security logs. Two gotchas matter most: monitoring templates are assigned by CMDB device group, so a server in the wrong group quietly misses the events your rules expect; and token expiry silently stops SaaS collection, which is why source-health monitoring with an absence rule is part of the design, not an afterthought.",
        f"{G} §3")
    T.table(s, ["Source category", "Mechanism", "Notes / gotchas"],
            [[clean(r[0]), clean(r[1]), clean(r[2])] for r in rows],
            col_widths=[1.3, 2.2, 3.0], font=13.5, header_font=14.5, row_h=0.55,
            alt="FortiSIEM integration mechanisms by source category")

    # 9 — Divider Part 2
    divider(prs, nxt(), 2, "Part 2 — Data",
            "How a failed logon becomes attributes, an eventType and CMDB context.",
            "Part two is about data: how a raw Windows 4625 becomes parsed attributes stamped with an eventType, how the ph-star system attributes govern analytics time and tenancy, and how CMDB enrichment flows into every rule. We also cover custom XML parsers, because parser changes are detection changes and deserve the same review. By the end of this part you should be able to read any parsed event in Analytics and say which attribute each rule will test.",
            f"{G} §4")

    # 10 — Parsing + CMDB big idea (skeleton 11 folded in)
    ev4625 = X.first_code(G, "4. Parsing").replace("(verify current string)", "†").replace("(network logon)", "")
    s = T.content_slide(prs, "Parsing & the CMDB big idea", SHORT, nxt(), TOTAL,
        "Normalization has two layers: the parser cuts event attributes and stamps an eventType, the key rules match on, and event-type groups let one rule match any logon failure across vendors. System attributes ride on every event: phRecvTime is the ingest epoch analytics actually use, so NTP discipline is a detection-correctness issue; phCustId carries tenancy; phEventCategory separates device events from incidents, flows and performance data. Then CMDB enrichment adds host type, criticality and business service — and CMDB quality is detection quality.",
        f"{G} §4", purpose="the 4625 event, FortiSIEM-shaped")
    T.code_panel(s, "4625 after parsing · fortisiem.md §4", wrap_code(ev4625, 64),
                 T.MARGIN, T.CONTENT_Y + 0.15, 6.1, 3.1, size=12.5)
    T._box(s, T.MARGIN + 6.4, T.CONTENT_Y + 0.15, T.CONTENT_W - 6.4, 3.25, radius=0.05)
    T._text(s, T.MARGIN + 6.65, T.CONTENT_Y + 0.32, T.CONTENT_W - 6.9, 0.4,
            "ph* stamps + CMDB rules", size=17, color=T.ACCENT, bold=True)
    T.bullets(s, [
        ("phRecvTime: ", "analytics use ingest time — NTP is detection correctness."),
        ("phCustId / phEventCategory: ", "tenant ID; 0 device, 1 incident, 4 flow, 6 performance."),
        ("Credentials privileged: ", "least-privilege, rotated discovery accounts."),
        ("Schedules = freshness dial: ", "daily servers, weekly user subnets."),
    ], x=T.MARGIN + 6.65, y=T.CONTENT_Y + 0.8, w=T.CONTENT_W - 6.9, size=14.5, gap=6)
    T.quote(s, "CMDB quality is detection quality.", T.MARGIN, T.CONTENT_Y + 3.55, T.CONTENT_W, size=24)

    # 11 — Custom parser XML
    parser_xml = code_blocks("4. Parsing")[1]
    s = T.content_slide(prs, "Custom parsers: XML with a test tool", SHORT, nxt(), TOTAL,
        "When no built-in parser fits, you write or clone an XML parser: patternDefinitions hold named regex building blocks, the eventFormatRecognizer decides which logs this parser claims — parsers are tried top to bottom, so recognizer specificity and order matter — and parsingInstructions extract fields and set attributes, including the eventType. The GUI parser test tool shows parsed attributes for sample logs before deployment; use it for every change, including missing fields and quoted values, then validate end to end through a Collector and a test rule.",
        f"{G} §4 (Custom parsers)", purpose="parser changes are detection changes")
    T.code_panel(s, "XML parser · fortisiem.md §4", wrap_code(parser_xml, 78),
                 T.MARGIN, T.CONTENT_Y + 0.15, 7.5, 4.3, size=12)
    T._box(s, T.MARGIN + 7.8, T.CONTENT_Y + 0.15, T.CONTENT_W - 7.8, 4.3, radius=0.05)
    T._text(s, T.MARGIN + 8.05, T.CONTENT_Y + 0.32, T.CONTENT_W - 8.3, 0.4,
            "Read it as three jobs", size=17, color=T.ACCENT, bold=True)
    T.bullets(s, [
        ("Claim: ", "recognizer regex + parser order."),
        ("Extract: ", "collectFieldsByRegex / key-value / JSON / XPath."),
        ("Stamp: ", "setEventAttribute sets eventType via when tests."),
        ("Prove: ", "parser test tool, then Collector + test rule."),
    ], x=T.MARGIN + 8.05, y=T.CONTENT_Y + 0.85, w=T.CONTENT_W - 8.3, size=15, gap=8)

    # 12–17 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: parsing, normalization, enrichment in FortiSIEM", SHORT, nxt(), TOTAL,
        "Three jobs happen to every event before a rule can use it, and FortiSIEM does all three in the open. Parsing cuts the raw log into named attributes: this value is the user, that one is the source address, this one is the host. Normalization gives the event a shared name: the parser stamps an eventType, the key rules match on, and event-type groups let one rule match any logon failure across vendors instead of listing every vendor string. Enrichment then joins context the log itself does not carry: at ingest, the CMDB adds device type, owner, criticality and business service, so rules can ask not only what happened, but on what, owned by whom, and how much it matters. House rules from the common guide apply throughout: parse faithfully before normalizing, preserve the raw event, and map semantics, not names — the actor's address, not any address that happens to appear in the log. Why it matters: a mis-mapped field makes detections fire on the wrong entity, which is worse than no detection at all.",
        f"{G} §4 + {COMMON} §B", purpose="three jobs, in order, before any rule")
    T.flow(s, ["Raw log", "Parse\ncut attributes", "Normalize\nstamp eventType", "Enrich\njoin CMDB context", "Rule\ntests all three"],
           y=T.CONTENT_Y + 0.25, active=3, alt="Parsing, normalization and enrichment in FortiSIEM")
    T.bullets(s, [
        ("Parsing — ", "cut the raw log into attributes: user, srcIpAddr, hostName, logonType."),
        ("Normalization — ", "every event gets a type label such as Win-Security-4625; labels are grouped (“all logon failures”), so one rule covers every vendor."),
        ("Enrichment — ", "CMDB context joined at ingest: device type, owner, criticality, business service."),
        ("House rules — ", "parse before normalizing; preserve the raw event; map semantics, not names."),
    ], y=T.CONTENT_Y + 2.05, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: “10 failures” becomes “10 failures against a tier-1 backup server”.",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "CMDB discovery: knowing what things are", SHORT, nxt(), TOTAL,
        "Discovery is how FortiSIEM learns what your estate actually contains. Discovery jobs run from Collectors or the Supervisor over SNMP, WMI or OMI, SSH and vendor APIs, using stored access credentials, on schedules you define. They populate the CMDB: identity such as hostname, addresses and MACs, hardware and software inventory, interfaces, services and topology, and — with your curation — business-service membership and criticality. That inventory is what parsers and rules reason about: enrichment reads it at ingest, and CMDB-condition rules filter on type, criticality or business service, or even on a device not being in the CMDB at all. Work the example: SRV-BACKUP01 is discovered as a Windows server, owner IT Ops (illustrative — the guide names no owner), criticality high, business service Backup. When its 4625 events arrive, they inherit that context, so U1 can escalate on a critical host without a second, duplicated rule. Three disciplines keep the CMDB honest: discovery credentials are privileged, so use dedicated least-privilege rotated accounts and audit who can view them; schedules are a freshness dial, daily for server subnets and weekly for user subnets; and first-seen log sources are reviewed so an undiscovered device sending logs is visible immediately. Why it matters: CMDB quality is detection quality — misclassify a domain controller and every rule that trusts criticality misfires in both directions.",
        f"{G} §4 (CMDB & discovery)", purpose="discovery builds the inventory rules reason about")
    two_col(s, "How discovery works", [
        "Jobs from Collectors / Supervisor: SNMP, WMI/OMI, SSH, vendor APIs",
        "Populates identity, inventory, interfaces, services, topology",
        "You curate business service + criticality; discovery alone cannot know them",
        "Schedules are a freshness dial: daily servers, weekly user subnets",
        "Credentials privileged: least-privilege, rotated, audited",
    ], "Example: SRV-BACKUP01", [
        "Discovered as: Windows server, 10.0.5.23",
        "Owner: IT Ops (illustrative) · Criticality: high · Service: Backup",
        "Its 4625 events inherit that context at ingest",
        "Post-incident variant: any network logon by a backup-service account from a non-backup host → Critical on first occurrence (one CMDB condition, no threshold)",
        "Stale entry? Every criticality rule inherits the error",
    ])
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: CMDB quality is detection quality — the inventory is detection content, not paperwork.",
            size=17.5, color=T.MUTED)

    _, brows = X.md_table(COMMON, "B. Parsing and normalization", 0)
    bmap = {clean(r[0]): clean(r[3]).replace("*", "") for r in brows}
    s = T.content_slide(prs, "Parsing walkthrough: raw log to attributes", SHORT, nxt(), TOTAL,
        "Walk one Night Shift failure through the parser, fact by fact — the table is the common-concepts mapping, FortiSIEM column. The event kind, a failed Windows logon, becomes eventType Win-Security-4625, the normalization key rules match on; verify the exact string in your tenant's Event Types list, because naming follows the vendor-channel-ID pattern. The account lands in the user attribute as svc-backup. The source address lands in srcIpAddr as 203.0.113.9. The result needs no separate field: the eventType itself implies failure, which is why event-type groups can match any logon failure across vendors. The host, SRV-BACKUP01, resolves to a CMDB device, so the reporting address becomes an asset with type, owner and criticality attached. And the vendor ID is not thrown away: the eventType encodes 4625, keeping the original evidence in the normalized name. Two system attributes ride along. phRecvTime is the ingest epoch, and analytics use that time, not the device clock — so NTP discipline is a detection-correctness issue, because a Collector clock five minutes fast smears every time-windowed rule touching its events. phCustId carries the tenant, one in Enterprise installs, and phEventCategory zero marks an external device event, as opposed to incidents, flows or performance data. Why it matters: U1 tests eventType group plus user plus srcIpAddr — the vendor code 4625 survives as evidence inside the eventType, while the rule logic stays vendor-neutral.",
        f"{COMMON} §B + {G} §4", purpose="one 4625, fact by fact")
    T.table(s, ["Fact", "In this event", "FortiSIEM attribute"],
            [["Event kind", "failed Windows logon", bmap["Event kind"]],
             ["Account", "svc-backup", bmap["Account"]],
             ["Source IP", "203.0.113.9", bmap["Source IP"]],
             ["Result", "failure", bmap["Result"]],
             ["Host", "SRV-BACKUP01", bmap["Host"]],
             ["Logon type", "network (3)", "logonType = 3 — U1 tuning filters on 3/10"],
             ["Vendor ID kept?", "4625", bmap["Vendor ID kept?"]]],
            col_widths=[1.3, 1.6, 2.6], font=14, header_font=14.5, row_h=0.52,
            alt="The 4625 event mapped fact by fact into FortiSIEM attributes")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.28, T.CONTENT_W, 1.2,
            "ph* stamps: phRecvTime = when FortiSIEM received the event (rules use this clock — a Collector 5 min fast breaks every time window) · phCustId = tenant · phEventCategory = 0 (external device event).\nWhy it matters: U1 tests the failure group + user + srcIpAddr; 4625 stays as evidence inside the eventType.",
            size=16, line_spacing=1.2)

    s = T.content_slide(prs, "Rule types: single-event vs correlation", SHORT, nxt(), TOTAL,
        "FortiSIEM rules come in two shapes, and the difference is how much evidence one event carries alone. A single-event rule fires on one matching event: one subpattern, a filter, a count of at least one. U2 is the example — one process-creation event whose command line deletes shadow copies, grouped by host and user over five minutes, is enough for a Critical incident, because outside a backup window that command has essentially one author; waiting for a second occurrence would waste the minutes the rule exists to buy. A correlation rule joins several events before it speaks: subpatterns combine with AND, FOLLOWED_BY, NOT and NOT_FOLLOWED_BY, and the group-by keys force the pieces to be the same actor against the same account. U1 is the example: subpattern A counts at least ten logon failures grouped by user and source address in ten minutes, subpattern B matches a success on the same keys, and FOLLOWED_BY joins them within ten minutes. Fourteen failures and one success, each individually unremarkable, become one High incident. The guide's rule-type list sits on top of these shapes: threshold, sequence, absence, baseline or statistical, and CMDB-condition rules. Why it matters: choose the shape by the behaviour — if one occurrence is already the incident, count to one and page; if meaning only emerges across events, correlate, and let the group-by do the joining.",
        f"{G} §5 + §5 U1, U2", purpose="one event is enough, or meaning emerges across events")
    two_col(s, "Single-event: U2 fires alone", [
        "One subpattern: filter + COUNT ≥ 1 (group by hostName + user, 5m)",
        "Example: vssadmin delete shadows on SRV-BACKUP01, 02:17 → Critical",
        "One occurrence is already the incident — waiting wastes the minutes",
        "Allowlist by signed parent + account + host role, never command string alone",
    ], "Correlation: U1 joins subpatterns", [
        "A: ≥10 failures, group by user + srcIpAddr, 10m · B: success, same keys",
        "A FOLLOWED_BY B within 10m → one High incident, events attached",
        "The group-by makes it the same attacker and account; FOLLOWED_BY only says which came first",
        "Rule types: threshold · sequence · absence (backup started, no “completed” in 4h) · baseline · CMDB-condition",
    ])
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: count to one when one event is the incident; correlate when it is not.",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "The incident lifecycle", SHORT, nxt(), TOTAL,
        "In FortiSIEM the incident is the alert container, and its lifecycle is where detections either stay trustworthy or quietly rot. A rule match generates an incident carrying title, severity, category, target, first and last seen, match count and the triggering events, with CMDB context attached in the Incident Explorer. Repeated matches update the existing incident — count and last-seen advance — so one brute-force campaign is one incident with hundreds of events, not hundreds of incidents; group identity rules by user plus source, host rules by host. Triage routes by severity and confidence: page the strong shapes, ticket the rest, and let CMDB criticality escalate severity rather than duplicating rules per tier. Remediation and notification policies send the incident to email, ticketing or chat with the target and link included. Closure is the step teams rush: incidents stay Active until cleared manually with a True or False Positive resolution, by the system, or automatically via clear conditions such as rule silent for N minutes. Auto-clear suits availability incidents and endangers security ones — a brute-force incident clearing because the attacker paused must still have been seen, so security rules get manual or long-silence clear. Work Night Shift: the U1 incident fires High at 02:14 with the fourteen failures and the success attached; a clear condition of no new failures for a short silence would close it while the attacker is already inside, so it stays open until an analyst closes it as a True Positive after containment. Those outcomes feed tuning: weekly, classify top rules by the resolution field, tune the rule, and re-test — mass-clearing without rule changes teaches the system nothing. Why it matters: the lifecycle turns rule matches into worked, measured incidents, and honest close reasons are next week's tuning backlog.",
        f"{G} §6 + §12", purpose="rule → incident → triage → close with an outcome")
    T.chevrons(s, ["Rule match", "Incident", "Triage", "Remediate / notify", "Close with outcome"],
               y=T.CONTENT_Y + 0.15, active=1, alt="The FortiSIEM incident lifecycle")
    T.bullets(s, [
        ("Grouping: ", "repeat matches update one incident (count + last-seen) — one campaign, one incident."),
        ("Clear conditions: ", "“rule silent for N minutes” suits availability; security rules get manual / long-silence clear."),
        ("Night Shift U1: ", "fires High 02:14; a short no-new-failures clear would hide an attacker already inside — close manually as True Positive."),
        ("Outcomes feed tuning: ", "weekly, classify top rules by resolution field, tune, re-test. Misbehaving rule? Check CMDB → parser → group-by → threshold, in that order — most “threshold problems” are identity problems wearing a number (§14)."),
    ], y=T.CONTENT_Y + 1.65, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: honest close reasons (True / False Positive) are data — they make next week's queue shorter.",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "UEBA baselines, with numbers", SHORT, nxt(), TOTAL,
        "UEBA answers a different question from a rule: not did this match a known-bad pattern, but is this normal for this entity? FortiSIEM UEBA, with ZoneFox lineage, is agent-based and separately licensed; models build per-user and per-device baselines from agent process, file, network and logon telemetry, raise anomaly incidents, and accumulate risk scores that rules and incident views can reference. Work the numbers on svc-backup. Its baseline is a nightly internal backup job: logons from internal backup infrastructure, in the backup window, with no external logons in a normal week. At 02:10 the observed behaviour breaks every dimension of that baseline at once: fourteen failures and then a success, from an external address, 203.0.113.9, against SRV-BACKUP01. Zero external logons in the baseline week against fourteen failures plus a success in three minutes is the anomaly — and the strong shape is anomaly plus rule incident on the same user and host, which is exactly what U1 provides at 02:14. Now the honest limits. Baselines need weeks of normal behaviour, so expect onboarding noise, and model service accounts separately: a backup account's behaviour is a schedule, not a person. UEBA sees agent and identity data only, so report agent coverage alongside findings — gaps are blind spots. And when the baseline and a rule disagree, believe the rule's evidence: use profile rules for explainable baselines and UEBA as a contributor to risk, never as the pager. Measure it like everything else: incident outcomes per rule are the precision signal, so suspect, in order, the CMDB, the parser, the group-by keys, and only then the threshold — most threshold problems are identity problems wearing a number. Why it matters: baselines catch the behaviour no rule was written for, but only when the context underneath them is true.",
        f"{G} §8 + {COMMON} §E", purpose="is this normal for this user, this device?")
    T.metric_cards(s, [
        ("~1 / night", "svc-backup baseline (90 days)", "type-3 logon in the backup window, always from the backup server; 0 external"),
        ("14 fails + success", "observed 02:10–02:13", "from 203.0.113.9 → SRV-BACKUP01"),
        ("Anomaly + U1", "the strong shape", "UEBA contributes risk; the rule pages at 02:14"),
    ], y=T.CONTENT_Y + 0.3, h=2.1)
    T.bullets(s, [
        ("Baseline: ", "per-user/device hours, sources, volumes — built over weeks."),
        ("Service accounts: ", "model separately — a backup account's “behaviour” is a schedule."),
        ("Honest limits: ", "agent/identity data only; report coverage gaps; believe the rule on disagreement."),
        ("Measure: ", "incident outcomes per rule (§E precision) — suspect, in order, the CMDB, the parser, the group-by keys, and only then the threshold (§14)."),
    ], y=T.CONTENT_Y + 2.6, size=17, gap=5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.9, T.CONTENT_W, 0.5,
            "Why it matters: baselines catch behaviour no rule was written for — if the context under them is true.",
            size=17.5, color=T.MUTED)

    # 18 — Divider Part 3
    divider(prs, nxt(), 3, "Part 3 — Detection",
            "Subpattern anatomy, then U1, U2 and U3 written the FortiSIEM way.",
            "Part three is detection. We start with subpattern anatomy — filter, aggregation, group-by, window, and the relationship operators — then work the section's three shared detections: brute force followed by success, shadow-copy deletion, and outbound connection to a threat-intelligence IP. Each gets its specification, a sample in and expected incident out, false positives and tuning knobs. Watch the group-by keys in every example: in FortiSIEM the group-by is the correlation, and the operator only adds ordering on top of it.",
            f"{G} §5")

    # 19 — Detection language anatomy
    s = T.content_slide(prs, "Detection language: subpatterns", SHORT, nxt(), TOTAL,
        "A rule is built from one or more subpatterns, each a self-contained query: a filter on eventType or group plus attribute and CMDB conditions, an aggregation such as count or distinct count, a group-by defining one correlation bucket, and a time window with a documented minimum interval of one hundred twenty seconds. Subpatterns combine with AND, FOLLOWED_BY, NOT and NOT_FOLLOWED_BY. On match the rule generates an incident with subpattern attributes copied in for the analyst. Rule types span threshold, sequence, absence, baseline and CMDB-condition rules.",
        f"{G} §5")
    T.flow(s, ["Filter\neventType + conditions", "Aggregation\nCOUNT / distinct / sum",
               "Group-by\ncorrelation bucket", "Window\nmin 120 s †", "Incident\nattributes copied in"],
           y=T.CONTENT_Y + 0.3, alt="Subpattern anatomy")
    headers, rows = X.md_table(G, "5. Detection language", 0)
    T.table(s, ["Operator", "Meaning", "Typical use"],
            [[clean(r[0]), clean(r[1]), clean(r[2])] for r in rows],
            col_widths=[1.6, 2.2, 2.4], y=T.CONTENT_Y + 2.3, font=14.5, row_h=0.55,
            alt="Subpattern relationship operators")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 20 — U1 spec + illustrative XML
    u1_xml = X.first_code(G, "U1. Brute force")
    s = T.content_slide(prs, "U1 — Brute force → success (T1110.001)", SHORT, nxt(), TOTAL,
        "U1 detects ten or more failed logons for one user from one source IP in ten minutes, followed by a success for the same user and source. Subpattern A aggregates the failure burst grouped by user and source IP; subpattern B matches the success on the same keys; FOLLOWED_BY joins them within ten minutes and the incident is High, copying user, source IP and host name. Rules are GUI-built, so the XML shown is an illustrative export shape only — the specification above it is the definition. The group-by is the rule.",
        f"{G} §5 U1", purpose="≥10 failures, same user + source, then a success")
    T._box(s, T.MARGIN, T.CONTENT_Y + 0.15, 5.6, 3.5, radius=0.05)
    T._text(s, T.MARGIN + 0.25, T.CONTENT_Y + 0.32, 5.1, 0.4, "Subpattern spec (the definition)",
            size=17, color=T.ACCENT, bold=True)
    T.bullets(s, [
        ("A burst: ", "logon-failure group, COUNT ≥ 10, 10m."),
        ("B success: ", "logon-success group, COUNT ≥ 1."),
        ("Group-by: ", "user + srcIpAddr on both subpatterns."),
        ("Join: ", "A FOLLOWED_BY B within 10m → High incident."),
    ], x=T.MARGIN + 0.25, y=T.CONTENT_Y + 0.85, w=5.1, size=15.5, gap=8)
    T.code_panel(s, "Illustrative XML · fortisiem.md §5 U1", wrap_code(u1_xml, 62),
                 T.MARGIN + 5.9, T.CONTENT_Y + 0.15, T.CONTENT_W - 5.9, 3.5, size=12)
    chip(s, "Validation: syntax-reviewed, not console-tested")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85, text="illustrative XML †")

    # 21 — U1 sample in → out
    s = T.content_slide(prs, "U1 — Sample in, incident out", SHORT, nxt(), TOTAL,
        "The sample is canonical Night Shift: fourteen failed logons for svc-backup from 203.0.113.9 against SRV-BACKUP01 between 02:10 and 02:13, then one successful network logon at 02:13. Expected output is a single High incident naming the account and source, with the triggering events attached. False positives are stale credentials, expired service-account passwords and NAT or VPN egress. Tuning: exceptions or higher thresholds for service accounts, logon types three and ten only, lower severity for known egress, and a lower threshold for privileged accounts.",
        f"{G} §5 U1")
    T.metric_cards(s, [
        ("14 × 4625", "failures in", "svc-backup · 203.0.113.9 · 02:10–02:13"),
        ("1 × 4624", "success", "same user + source · 02:13 · logon type 3"),
        ("High", "incident out", "target SRV-BACKUP01, events attached"),
    ], y=T.CONTENT_Y + 0.3, h=2.1)
    T.bullets(s, [
        ("False positives: ", "stale credentials · expired service passwords · NAT/VPN egress."),
        ("Tuning knobs: ", "service-account exceptions · logon type 3/10 · egress severity · privileged threshold ↓."),
        ("Distributed variant: ", "drop srcIpAddr from the group-by as a second, higher-threshold rule."),
    ], y=T.CONTENT_Y + 2.9, size=18)
    chip(s, "Validation: syntax-reviewed, not console-tested")

    # 22 — U2 shadow-copy deletion
    u2_sec = X.section(G, "U2. Shadow-copy")
    m = re.search(r"`\((vssadmin.*?)\)`", u2_sec, re.S)
    u2_regex = "(" + m.group(1) + ")" if m else ""
    s = T.content_slide(prs, "U2 — Shadow-copy deletion (T1490)", SHORT, nxt(), TOTAL,
        "U2 is a single-event subpattern: a process-creation event whose command line matches the shadow-copy deletion regex, grouped by host and user over five minutes, generating a Critical incident with host, user, process and the full command line copied in. The sample is vssadmin delete shadows on SRV-BACKUP01 at 02:17. Backup software rotating snapshots is the false positive, so allowlist by signed parent process plus service account plus host role — never by command string alone. Confirm your parser populates the command-line attribute: a rule on an empty attribute fails silently.",
        f"{G} §5 U2", purpose="ransomware precursor — value is minutes")
    T.code_panel(s, "Command-line regex · fortisiem.md §5 U2 (case-insensitive)",
                 wrap_code(u2_regex, 100), T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 2.2, size=12)
    T.bullets(s, [
        ("Spec: ", "process-creation group · COUNT ≥ 1 · group by hostName + user · 5m → Critical."),
        ("Sample: ", "vssadmin.exe delete shadows /all /quiet · SRV-BACKUP01 · 02:17."),
        ("Allowlist: ", "signed parent + service account + host role; CMDB device-group exception for the backup agent."),
    ], y=T.CONTENT_Y + 2.65, size=18)
    chip(s, "Validation: syntax-reviewed, not console-tested")

    # 23 — U3 TI IP match
    s = T.content_slide(prs, "U3 — Outbound to a TI-listed IP (T1071)", SHORT, nxt(), TOTAL,
        "U3 matches a network-connection or firewall-allow event whose destination IP is in the TI-Malware-IPs watch list, grouped by source host and destination over five minutes. Severity is High, escalating to Critical on CMDB-critical hosts — criticality comes from the inventory, not a duplicated rule. The sample is SRV-BACKUP01 at 10.0.5.23 connecting to 203.0.113.66 on port 443 at 02:19, listed by FortiGuard IOC. False positives are stale indicators and shared CDN addresses; tune by confidence-tiering and expiring entries, and retrohunt when new indicators land.",
        f"{G} §5 U3")
    T.flow(s, ["Firewall allow /\nflow event", "destIpAddr IN\nwatch list TI-Malware-IPs",
               "Group by\nhost + destIpAddr", "High incident\nCritical if CMDB-critical"],
           y=T.CONTENT_Y + 0.35, active=1, alt="U3 watch-list match flow")
    T.bullets(s, [
        ("Sample: ", "SRV-BACKUP01 (10.0.5.23) → 203.0.113.66:443 at 02:19, FortiGuard IOC listed."),
        ("False positives: ", "stale indicators · shared CDN/cloud IPs · scanner egress."),
        ("Tuning: ", "confidence tiers + expiry · distinct-host variant (many hosts = feed error) · retrohunt new indicators."),
    ], y=T.CONTENT_Y + 2.5, size=18)
    chip(s, "Validation: syntax-reviewed, not console-tested")

    # 24 — Divider Part 4
    divider(prs, nxt(), 4, "Part 4 — Operations",
            "Incidents, threat intel, UEBA, hunting and guarded automation.",
            "Part four is operations: the incident as FortiSIEM's alert container and why auto-clear endangers security incidents, threat intelligence through FortiGuard IOC and watch lists, UEBA as a contributor rather than a pager, three starter hunts in Analytics, and the automation principle — enrichment always, containment guardrailed, irreversible actions approval-gated. This is the part of the deck where severity, lifecycle and tuning discipline decide whether good detections stay good once real traffic arrives.",
            f"{G} §6–§9, §11")

    # 25 — Incident container
    s = T.content_slide(prs, "The incident container", SHORT, nxt(), TOTAL,
        "FortiSIEM's alert container is the incident: title, severity, category, target, first and last seen, match count and triggering events, worked in the Incident Explorer with CMDB context attached. Repeated matches update the existing incident, so one brute-force campaign is one incident with hundreds of events, not hundreds of incidents. Severity comes from the rule and escalates with CMDB criticality. The lifecycle warning: auto-clear suits availability incidents and endangers security ones — a brute-force incident clearing because the attacker paused must still have been seen, so security rules get manual or long-silence clear.",
        f"{G} §6")
    T.flow(s, ["Rule match", "Incident\n(grouped, deduped)", "Incident Explorer\n+ CMDB context",
               "Triage\npage / ticket", "Clear\nmanual for security"],
           y=T.CONTENT_Y + 0.35, active=1, alt="Incident lifecycle")
    T.bullets(s, [
        ("Grouping: ", "identity rules by user+source, host rules by host — one incident, 400 events."),
        ("Severity: ", "rule confidence first, CMDB criticality escalates — don't duplicate rules per tier."),
        ("Auto-clear endangers security incidents: ", "availability-style clear conditions hide unseen attacks."),
        ("Tuning loop: ", "weekly, classify top rules by resolution field, tune the rule, re-test."),
    ], y=T.CONTENT_Y + 2.5, size=18)

    # 26 — TI + UEBA
    s = T.content_slide(prs, "Threat intel + UEBA: honest limits", SHORT, nxt(), TOTAL,
        "Threat intelligence arrives through the FortiGuard IOC subscription and custom CSV or STIX/TAXII feeds landing in watch lists that rules test directly. Expiry and confidence are the whole game: thirty to ninety days for IPs and domains, high-confidence lists page, low-confidence lists hunt only. UEBA has ZoneFox lineage, is agent-based and separately licensed, building per-user and per-device baselines and risk scores. Use it as a contributor, not a pager: anomaly plus rule incident on the same user or host is the strong shape, and agent coverage gaps are blind spots to report.",
        f"{G} §7–§8")
    two_col(s, "Threat intel", [
        "FortiGuard IOC subscription † + CSV / STIX-TAXII custom feeds",
        "Watch lists tested by rules (U3) and Analytics filters",
        "Expiry 30–90 days; confidence tiers page vs hunt-only",
        "Retrospective search is cheap — storage is unmetered",
    ], "UEBA", [
        "ZoneFox lineage, agent-based, separately licensed †",
        "Per-user/device baselines + risk scores",
        "Contributor, not pager — rules page, anomalies accumulate",
        "Sees agent/identity data only; report coverage gaps",
    ])
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 27 — Hunting
    s = T.content_slide(prs, "Hunting in Analytics: three starters", SHORT, nxt(), TOTAL,
        "Hunting happens in Analytics: attribute and eventType filters, time ranges and group-by aggregations — a filter-and-aggregate model, not a free-text language — and saved hunts graduate into rules by rebuilding the logic as subpatterns. The three starters pair with U1 to U3: scope the attacker by source IP over seven days, run the ransomware-precursor hunt before enabling U2 to find your backup software's footprint, and hunt rare external destinations where one host connects repeatedly. Hunt on trusted phRecvTime ranges and use CMDB filters like tier-one servers only.",
        f"{G} §9")
    T.card_grid(s, [
        ("H1 · Who else did the attacker touch?", "srcIpAddr = 203.0.113.9, 7 days, all eventTypes; group by user, hostName. Then pivot: same user, all sources."),
        ("H2 · Ransomware precursors this week", "Process-creation; command line contains vssadmin / shadowcopy / wbadmin delete; group by hostName, user. Run before enabling U2."),
        ("H3 · Rare external destinations", "Flow/firewall-allow, external dest; distinct-host count = 1, ≥20 connections/24h; sort by bytes out. Rare + repeated + one host = beaconing shape."),
    ], cols=3, h=3.6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.15, T.CONTENT_W, 0.8,
            "Discipline: hypothesis first (named ATT&CK technique, v20-pinned), time-box, save with rationale, promote through the §5 lifecycle.",
            size=16.5, color=T.MUTED)

    # 28 — SOAR / automation
    s = T.content_slide(prs, "Automation: enrich always, contain conditionally", SHORT, nxt(), TOTAL,
        "Two tiers: built-in remediation scripts — block an IP on a FortiGate, disable an AD user, shut a switch port — and FortiSOAR as the separate full SOAR, with two-way incident escalation. The standing principle is automate enrichment fully, containment conditionally, irreversible actions only with approval. Enrichment attaches CMDB context and TI verdicts at creation. Guardrailed containment is time-boxed with allowlist checks and a per-playbook kill switch. Host isolation and privileged-account disables are approval-gated: the incident proposes, an analyst approves, and action and approver are logged.",
        f"{G} §11")
    T.flow(s, ["Incident created", "Enrich\nalways", "Contain\nguardrailed, time-boxed",
               "Approve\nirreversible actions", "Log action\n+ approver"],
           y=T.CONTENT_Y + 0.35, active=2, alt="Automation tiers")
    T.bullets(s, [
        ("U3 shape: ", "block destination IP 24h + ticket; never block own egress."),
        ("U1 shape: ", "force password reset / session revoke + page; never disable break-glass accounts."),
        ("U2 shape: ", "Critical → enrichment → isolation proposed → analyst approves → manual closure, auto-clear off."),
    ], y=T.CONTENT_Y + 2.5, size=18)

    # 29 — Divider Part 5
    divider(prs, nxt(), 5, "Part 5 — Night Shift",
            "One incident, FortiSIEM's telemetry: CMDB context changes the temperature.",
            "Part five replays Night Shift in FortiSIEM. The facts are canonical across all four guides: 203.0.113.9 brute-forces svc-backup on SRV-BACKUP01, fourteen failures by 02:13, success, LSASS access, shadow-copy deletion and egress to a TI-listed address. What FortiSIEM adds is the incident header: CMDB context naming the backup server, its criticality and its business service before the analyst opens a single event.",
            f"{G} §12")

    # 30 — Night Shift timeline
    s = T.content_slide(prs, "Night Shift in FortiSIEM", SHORT, nxt(), TOTAL,
        "At 02:14 the U1 incident fires: High, target SRV-BACKUP01, fourteen failures from 02:10 to 02:13 and the success at 02:13 attached — and the header carries CMDB context: Windows backup server, criticality High, business service Backup. Pivots show the source touched only this account and host. At 02:16 a Critical LSASS incident joins it, and the analyst groups both into a case. U2 fires Critical at 02:17, isolation is approved, and at 02:19 U3 shows the outbound connection beat isolation to 203.0.113.66.",
        f"{G} §12")
    T.timeline(s, [
        ("02:10", "Brute force: 203.0.113.9 → svc-backup"),
        ("02:13", "14th failure, then success (type 3)"),
        ("02:14", "U1 incident: High · CMDB: Backup, criticality High"),
        ("02:16", "LSASS incident: Critical — grouped into a case"),
        ("02:17", "U2: shadow-copy deletion, Critical"),
        ("02:19", "U3: egress to 203.0.113.66"),
    ], y=T.CONTENT_Y + 1.5, alt="Night Shift timeline in FortiSIEM")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.9, T.CONTENT_W, 1.0,
            "Canonical facts: attacker 203.0.113.9 · host SRV-BACKUP01 (10.0.5.23) · 14 failures 02:10–02:13 · success 02:13.",
            size=16.5, color=T.MUTED)

    # 31 — Pivots, containment, closure
    s = T.content_slide(prs, "Pivots, containment, closure", SHORT, nxt(), TOTAL,
        "Containment runs through the Fabric: FortiEDR isolates SRV-BACKUP01 with the management channel retained, the FortiGate blocks 203.0.113.9, and svc-backup is disabled in AD with sessions revoked — tonight's backup failure is an acceptable cost. Scoping shows the TI destination touched only this host, with small DNS queries and no large transfer, but LSASS access means the host is rebuilt and every cached credential rotates. The closing lesson is a CMDB-aware U1 variant: any network logon by a backup-service account from a non-backup host is Critical on first occurrence.",
        f"{G} §12")
    T.metric_cards(s, [
        ("02:14", "U1 High incident", "CMDB: Backup service, criticality High"),
        ("02:16", "LSASS Critical", "unsigned binary, temp folder — case opened"),
        ("02:17", "U2 Critical", "isolation approved; svc-backup disabled"),
        ("02:19", "U3 egress", "203.0.113.66 — beat isolation, no bulk transfer"),
    ], y=T.CONTENT_Y + 0.3, h=2.1)
    T.bullets(s, [
        ("Pivots: ", "srcIpAddr 7 days (one account, one host) · user baseline (nightly internal job) · host since 02:14."),
        ("Closure: ", "rebuild, rotate credentials, DCs clean; incidents close manually as True Positive."),
        ("Lesson: ", "CMDB-aware U1 variant — backup account from a non-backup host = Critical on first occurrence."),
    ], y=T.CONTENT_Y + 2.9, size=18)

    # 32 — Roadmap + pitfalls
    s = T.content_slide(prs, "Roadmap: 8 weeks, and the pitfalls", SHORT, nxt(), TOTAL,
        "The roadmap runs five phases over eight weeks: expensive-to-change decisions first — Enterprise versus Service Provider, storage backend, retention, RBAC, NTP — then foundations and priority ingestion, parsing validation with a CMDB sprint, detection hardening with TI and a UEBA baseline, and finally response, automation and reporting. The pitfalls table names the failure modes, and the tuning law orders the suspects: when a rule misbehaves, suspect the CMDB first, then the parser, then the group-by keys, and only then the threshold. Most threshold problems are identity problems wearing a number.",
        f"{G} §13–§14")
    T.chevrons(s, ["Phase 0\nDecisions", "Phase 1\nFoundations", "Phase 2\nParsing + CMDB",
                   "Phase 3\nHardening + TI", "Phase 4\nResponse + reporting"],
               y=T.CONTENT_Y + 0.25, active=2, alt="Eight-week implementation phases")
    T.table(s, ["Pitfall", "Cause → fix"],
            [["Wrong severity / silence", "CMDB criticality wrong → fix discovery; never edit thresholds per host"],
             ["EPS exhausted by noise", "Performance jobs, debug logs, flows → measure by category, filter at Collector"],
             ["Rule silently never fires", "Parser misses the attribute / eventType differs → inspect one real event, rule-test"],
             ["Incidents auto-clear unseen", "Availability-style clear conditions → security rules: manual / long-silence clear"]],
            col_widths=[2.2, 4.2], y=T.CONTENT_Y + 1.85, font=14.5, row_h=0.52,
            alt="Top FortiSIEM pitfalls")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.8, T.CONTENT_W, 0.5,
            "Tuning law: suspect CMDB → parser → group-by → threshold, in that order.",
            size=16.5, color=T.ACCENT, bold=True)

    # 33 — Things that change + migration + interview + closing
    s = T.content_slide(prs, "Things that change, migration, closing", SHORT, nxt(), TOTAL,
        "Close with accuracy. Re-verify before relying on: the current 7.6.x minor, storage-backend posture, FortiSIEM Cloud packaging, licensing models, UEBA features, the built-in TI source list, exact eventType strings in your tenant, and the rule XML export schema — snippets here are illustrative. Migration: QRadar is the closest model, building blocks becoming subpattern filters and offenses becoming incidents; SecOps match variables become group-bys; Wazuh decoders become XML parsers. What never translates is thresholds — re-baseline every number in shadow mode. Practise the interview question aloud, then pick a good first issue.",
        f"{G} §15 + Things that change")
    T.table(s, ["Re-verify before relying on †", "Migration one-liners"],
            [["Current minor (7.6.1 at verification); storage posture", "From QRadar: closest model — BB ≈ subpattern filters, offense ≈ incident"],
             ["Licensing models; Cloud units; UEBA inclusions", "From SecOps: match variables → group-bys; joins → FOLLOWED_BY"],
             ["eventType strings; XML export schema (illustrative)", "From Wazuh: decoders → XML parsers; CDB lists → watch lists"],
             ["TI source list; compliance packs; HA behaviour", "Never translates: thresholds — re-baseline in shadow mode"]],
            col_widths=[3.0, 3.4], y=T.CONTENT_Y + 0.15, font=13.5, header_font=14, row_h=0.5,
            alt="Things that change and migration one-liners")
    T.card_grid(s, [
        ("Repo", "soc-siem-fundamentals. Guide: fortisiem.md. Licence: MIT."),
        ("Go deeper", "rules/fortisiem.md (10 implementations). Next: Deck 05 Wazuh."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md."),
        ("Interview angle", "“Supervisor vs Worker vs Collector?” + “Why CMDB matters?”"),
    ], cols=4, y=T.CONTENT_Y + 3.0, h=1.85)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.95, T.CONTENT_W, 0.4,
            "Sister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=14, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
