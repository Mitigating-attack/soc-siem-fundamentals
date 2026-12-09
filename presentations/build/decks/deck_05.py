"""Deck 05 — Wazuh: The Free SIEM You Can Test at Home.

Outline: presentations/DESIGN.md §2.0 skeleton + Deck 05 table (28 slides).
Code is extracted from guides/siem-platforms/wazuh.md at build time and
sliced, never retyped; U1 splits across slides 14-15 (100101+100102, then
the 100103 outcome in the io-card) and U3 splits across slide 17 + callout.
Canonical Night Shift facts only (guide §12): attacker 203.0.113.9,
SRV-BACKUP01 (10.0.5.23), 14 failures 02:10-02:13, success 02:13.
Targets Wazuh 4.x (4.14 line at verification); no 5.x features.
"""
import sys, pathlib, re, json
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import theme as T
import extract as X

SHORT = "05 · Wazuh"
TOTAL = 28
G = "guides/siem-platforms/wazuh.md"
FIXTURE = "tests/wazuh/u1-windows-brute-force.log"
VALIDATION = "Validation: XML well-formedness validated + logtest fixtures"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def code_blocks(heading):
    sec = X.section(G, heading)
    return [m.group(2) for m in re.finditer(r"```(\w*)\n(.*?)```", sec, re.S)]


def wrap_code(code, width=100):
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


def rule_block(xml, rule_id):
    """Slice one <rule id=...>...</rule> block out of extracted XML."""
    m = re.search(rf'[ \t]*<rule id="{rule_id}".*?</rule>', xml, re.S)
    assert m, f"rule {rule_id} not found in extracted XML"
    return m.group(0)


def divider(prs, n, part_no, title, learn, notes, source):
    s = T.content_slide(prs, title, SHORT, n, TOTAL, notes, source)
    T._text(s, T.W - T.MARGIN - 4.2, 2.1, 4.2, 2.2, f"{part_no:02d}", size=110,
            color=T.SURFACE_ALT, bold=True, align=PP_ALIGN.RIGHT)
    T._text(s, T.MARGIN, 2.55, 8.5, 0.4, f"PART {part_no}", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN, 3.05, 9.0, 1.2, learn, size=21, color=T.MUTED, line_spacing=1.2)
    return s


def chip(slide, text, y=T.CONTENT_Y + 4.85):
    sp = T._box(slide, T.MARGIN, y, 6.8, 0.4, fill=T.BG, line=T.ACCENT, line_w=1.25, radius=0.5)
    T._text(slide, T.MARGIN + 0.15, y + 0.06, 6.6, 0.3, text, size=12, color=T.ACCENT, bold=True)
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
    T.title_slide(prs, "05", "Wazuh: The Free SIEM You Can Test at Home",
                  "Decoders, XML rules and wazuh-logtest · host telemetry (FIM / SCA / vuln) · honest limits",
                  "Welcome to deck five. Wazuh is the free, agent-first SIEM you can run in Docker and test before anything pages anyone: every rule in this deck ships with logtest fixtures. We follow the shared skeleton — platform, data, detection, operations, Night Shift, adoption — targeting Wazuh 4.x, the 4.14 line at verification, with no 5.x features. Where the counting engine approximates, the deck says so plainly.",
                  f"{G} (intro, At a glance)")
    n = 1

    # 2 — Promise + agenda
    s = T.content_slide(prs, "The promise, in six parts", SHORT, nxt(), TOTAL,
        "By the end you will be able to decode a custom log, chain XML rules with frequency and same_field correlation, prove each detection with logtest fixtures, and state honestly what Wazuh cannot do: no distinct-count correlation, no native UEBA in 4.x, and no native case object. Wazuh contributes 10 of the 44 platform implementations counted separately from the 137 explained detections, and technique tags are pinned to ATT&CK v20 across the repo.",
        f"{G} (intro) + presentations/DESIGN.md §2.0")
    T.quote(s, "Every rule can be exercised with wazuh-logtest before it ever pages anyone.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=23)
    T.card_grid(s, [
        ("Part 1 · Platform", "Agent, manager, indexer, dashboard; cost shape; integration map."),
        ("Part 2 · Data", "Pre-decode → decode → rule match; decoders; the logtest loop."),
        ("Part 3 · Detection", "Levels, chaining, correlation — then U1, U2, U3 with fixtures."),
        ("Part 4 · Operations", "Alerts without a case object; TI, UEBA honesty, hunts, active response."),
        ("Part 5 · Night Shift", "100103 pages at 02:14; TheHive case; Shuffle containment."),
        ("Part 6 · Adopt", "Eight-week roadmap, pitfalls, accuracy notes, migration, interview prep."),
    ], cols=3, y=T.CONTENT_Y + 1.7, h=3.3)

    # 3 — At a glance
    s = T.content_slide(prs, "Wazuh at a glance", SHORT, nxt(), TOTAL,
        "Deployment is self-hosted open source — on-prem, cloud VM, Docker or Kubernetes — or Wazuh Cloud as managed SaaS, with an agent-first design and OSSEC heritage. The data model is decoded fields: Windows events land as win-star fields, syslog as static fields like srcip and user, with no single enforced schema. Detection is XML rules chained with if_sid and if_group, correlated with frequency, timeframe and if_matched_sid, matched with OSRegex or PCRE2 and enriched with CDB lists. This guide targets 4.x, the 4.14 line at verification.",
        f"{G} (At a glance)")
    T.metric_cards(s, [
        ("Self-hosted / Cloud", "Deployment", "Docker, Kubernetes, VMs — or Wazuh Cloud SaaS"),
        ("Decoded fields", "Data model", "win.* dynamic fields; static srcip/user; no enforced schema"),
        ("XML rules", "Detection language", "if_sid chains · frequency correlation · CDB lists"),
    ], y=T.CONTENT_Y + 0.5, h=2.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.3, T.CONTENT_W, 1.3,
            "Targets Wazuh 4.x (4.14 line at verification); no 5.x features. Companion pack: rules/wazuh.md · fixtures: tests/wazuh/.",
            size=18, color=T.MUTED, line_spacing=1.2)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.5)

    # 4 — Shines / hurts
    s = T.content_slide(prs, "Where it shines, where it hurts", SHORT, nxt(), TOTAL,
        "Wazuh shines on host telemetry: file integrity monitoring, SCA checks, inventory and vulnerability detection come from the same agent that ships the logs. Testability is the second shine — free, Docker-runnable, logtest-verifiable. The cost shape helps too: no per-agent or per-gigabyte licence metering in the open-source core. The hurts are structural: correlation is a counting engine, not a query language, so distinct-count, joins and absence detection live elsewhere; there is no native case object; and scale — indexer shards, manager clustering, ruleset performance — is engineering you own.",
        f"{G} (Where it shines / Where it hurts)")
    two_col(s, "Where it shines", [
        "Host telemetry: FIM, SCA, inventory, vuln — same agent",
        "Testability: free, Docker, wazuh-logtest before production",
        "No licence metering in the open-source core †",
        "Home-runnable lab: single-node behaves like production",
    ], "Where it hurts", [
        "Counting engine: no distinct-count, joins or absence",
        "No native case object — grouping lives in TheHive/ITSM",
        "Scale is your problem: shards, clustering, ruleset perf",
        "Some pack detections are honest approximations",
    ])
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 5 — Divider Part 1
    divider(prs, nxt(), 1, "Part 1 — Platform",
            "Four moving parts, the cost shape, and how sources get in.",
            "Part one covers the platform: agent, manager, indexer and dashboard, and how analysis is streaming on the manager — a rule engine first, search platform second. Then the licensing and cost model, where people are the dominant cost on small teams, and the integration map whose gotchas column is where projects actually lose weeks. Everything here runs on your hardware, so the operational burden discussed in this part is part of the product, not an optional extra.",
            f"{G} §1–§3")

    # 6 — Architecture
    s = T.content_slide(prs, "Architecture: four moving parts", SHORT, nxt(), TOTAL,
        "Agents on endpoints collect event channels and logs, run FIM, SCA and inventory, and initiate the manager connection, so hosts need no inbound Wazuh ports. The manager receives agent traffic, enrols agents, and runs analysisd — decoders plus ruleset — with modules for cloud wodles and integratord for outbound integrations. Filebeat ships alerts into the OpenSearch-based indexer under daily indices, and the dashboard presents Security events, Integrity monitoring, SCA, Vulnerabilities and MITRE modules. Two sizing drivers dominate: events per second into analysisd, and indexed volume times retention.",
        f"{G} §1")
    T.flow(s, ["Agents\nWindows + Sysmon, Linux + auditd", "Manager\nremoted · authd · analysisd",
               "Filebeat", "Indexer\nOpenSearch cluster", "Dashboard\n+ REST API"],
           y=T.CONTENT_Y + 0.35, active=1, alt="Wazuh architecture flow")
    T.bullets(s, [
        ("Streaming analysis: ", "every event is decoded and matched on the manager — a rule engine first, search second."),
        ("Side paths: ", "analysisd → active response; integratord → Shuffle / TheHive; syslog sources arrive agentless."),
        ("Sizing drivers: ", "EPS into analysisd · indexed volume × retention (archives make the indexer the bill)."),
        ("Shapes: ", "single-node/Docker for labs; separated manager + indexer clusters for production."),
    ], y=T.CONTENT_Y + 2.45, size=18)

    # 7 — Licensing
    s = T.content_slide(prs, "Licensing: free core, people cost", SHORT, nxt(), TOTAL,
        "The core — agent, manager, indexer, dashboard — is free under GPLv2 with no per-agent fee, seat cost or ingestion metering self-hosted, so you never choose between collecting a source and staying in licence. What costs money is infrastructure that grows with retention, people — upgrades, cluster health, decoder and rule maintenance, the dominant cost on small teams — and optional vendor spend such as Wazuh Cloud or support tiers. The traps: archiving everything with no retention policy, hot retention beyond the investigation window, and free meaning no owner.",
        f"{G} §2")
    T.bullets(s, [
        ("GPLv2 core †: ", "no per-agent, seat or ingestion metering self-hosted."),
        ("Infrastructure: ", "indexer storage/memory, manager CPU, backups — grows with retention."),
        ("People (dominant): ", "upgrades, cluster health, decoder/rule maintenance."),
        ("Optional: ", "Wazuh Cloud buys back operations; support tiers buy an SLA †."),
        ("Traps: ", "logall_json with no ISM policy · over-long hot retention · “free means no owner”."),
    ], size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.6)

    # 8 — Integration mechanisms
    headers, rows = X.md_table(G, "3. Integration mechanisms", 0)
    s = T.content_slide(prs, "Integration mechanisms", SHORT, nxt(), TOTAL,
        "Wazuh collects four ways: the agent, syslog to the manager, API wodles run by modulesd, and integrations that push alerts out. The gotchas decide project timelines: Windows event channels decode to dynamic win-star fields so correlation needs same_field; UDP syslog loss is silent, so prefer TCP and monitor source silence; cloud wodles poll with minutes of latency and per-account credential scoping. Enrolment gates everything — agents authenticate, then talk to the manager — and centralised agent configuration by group is your blast-radius control: pilot every change on a canary group.",
        f"{G} §3")
    T.table(s, ["Source", "Mechanism", "Gotchas"],
            [[clean(r[0]), clean(r[1]), clean(r[3])] for r in rows],
            col_widths=[1.2, 2.0, 3.2], font=13, header_font=14, row_h=0.55,
            alt="Wazuh integration mechanisms by source category")

    # 9 — Divider Part 2
    divider(prs, nxt(), 2, "Part 2 — Data",
            "Three phases, one convention you maintain, and the logtest loop.",
            "Part two is data: the three analysis phases — pre-decode, decode, rule match — and the honest data model behind them. Wazuh enforces no single schema, so normalization is a convention you maintain, and field spelling decides whether correlation works. We end with the logtest loop, because a decoder is a regex you maintain forever and fixtures are how you prove it still works.",
            f"{G} §4")

    # 10 — Decoding worked example
    blocks4 = code_blocks("4. Parsing")
    s = T.content_slide(prs, "Decoding: parent claims, child extracts", SHORT, nxt(), TOTAL,
        "Analysis runs in three phases: pre-decoding extracts the syslog header, decoding runs the matching decoder to extract fields, and rule matching evaluates the ruleset. The worked example is a billing API auth-failure line: a parent decoder claims anything from billing-api with a cheap prematch, and a child extracts user, source and reason. The deliberate choice is naming captures user and srcip — the static field names — so stock correlation tags and CDB lookups work on this source without extra plumbing. If the app can emit JSON, skip the decoder entirely.",
        f"{G} §4", purpose="pre-decode → decode → rule match")
    T.code_panel(s, "Raw line · wazuh.md §4", wrap_code(blocks4[0], 100),
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 1.15, size=12)
    T.code_panel(s, "local_decoder.xml · wazuh.md §4", wrap_code(blocks4[1], 100),
                 T.MARGIN, T.CONTENT_Y + 1.5, T.CONTENT_W, 3.0, size=12)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.65, T.CONTENT_W, 0.5,
            "Captures land in static fields (user, srcip) so same_user / same_srcip and CDB lookups work. Custom decoders live in local_decoder.xml — never edit stock files.",
            size=15.5, color=T.MUTED)

    # 11 — Normalization big idea + logtest loop
    s = T.content_slide(prs, "Normalization is a convention you maintain", SHORT, nxt(), TOTAL,
        "Wazuh enforces no single schema: syslog decoders populate static fields like srcip, dstip and user, while Windows EventChannel events decode into dynamic win.system and win.eventdata fields, and JSON flattens through the stock JSON decoder. Two sources can call one concept srcip and win.eventdata.ipAddress, and correlation tags care deeply about the difference. The logtest loop prints all three phases for one line: paste a sample, check decoder and fields, check rule ID and level, adjust — keeping samples in version control. Remember: level-zero matches are discarded and cannot feed if_matched_sid.",
        f"{G} §4")
    two_col(s, "Static vs dynamic fields", [
        "Static: srcip, dstip, user — stock tags (same_srcip) apply",
        "Dynamic: win.eventdata.ipAddress, targetUserName, commandLine",
        "Windows correlation needs same_field on win.eventdata.*",
        "One 4625 = win.* document; failure 60122, success 60106",
    ], "The logtest loop", [
        "Paste a real sample → decoder + fields → rule ID/level → adjust",
        "Correlation state persists within a session — feed lines in order",
        "Level-0 matches can't feed if_matched_sid (use level ≥ 1)",
        "Fixtures in version control; re-run after every ruleset change",
    ])

    # 12 — Divider Part 3
    divider(prs, nxt(), 3, "Part 3 — Detection",
            "Levels, chaining and counting correlation — then U1, U2, U3.",
            "Part three is detection: rule anatomy with levels as routing, chaining with if_sid, and correlation as counting — frequency and timeframe over earlier matches, pinned by same_field where fields are dynamic. Then the three shared detections, each with its fixture and expected alert, so you can prove every claim on this deck at home with logtest. The fixtures under tests/wazuh are the evidence standard: if a rule cannot fire on its fixture, it is not ready to page anyone.",
            f"{G} §5")

    # 13 — Detection language anatomy
    s = T.content_slide(prs, "Detection language: levels, chains, counts", SHORT, nxt(), TOTAL,
        "A rule is an XML block: an ID, a level from zero to sixteen, conditions, a description, and usually group and MITRE tags. Custom rules live in local_rules.xml with IDs from one hundred thousand to one hundred twenty thousand. Treat levels as routing: email and active response key off them. Chaining with if_sid makes a rule evaluate only events a parent matched. Correlation adds frequency and timeframe, counting earlier matches constrained by same_srcip, same_user or same_field for dynamic fields — and timeframe without frequency is a lookback. A MITRE tag is a claim, not coverage.",
        f"{G} §5")
    T.table(s, ["Level", "Meaning in practice", "Routing"],
            [["0", "Ignored — suppression/grouping, never alerts", "silent"],
             ["3 / 5", "Successful/authorised · user error (missed password)", "telemetry"],
             ["7–9", "Bad-word / first-seen / invalid-source context", "context"],
             ["10", "Multiple user errors — brute-force pattern", "same-day"],
             ["12", "High importance", "pages"],
             ["14 / 15", "High-importance security event · severe attack", "pages"]],
            col_widths=[1.2, 3.6, 1.6], y=T.CONTENT_Y + 0.15, font=14.5, row_h=0.5,
            alt="Wazuh rule levels in practice")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.9, T.CONTENT_W, 1.2,
            "Chaining: if_sid / if_group · field tests (OSRegex or PCRE2) · Correlation: frequency + timeframe + if_matched_sid, pinned by same_field (Windows) · Custom IDs 100000–120000 · CDB lists for TI lookups.",
            size=16.5, color=T.MUTED, line_spacing=1.2)

    # 14 — U1 part 1: 100101 + 100102
    u1_xml = X.first_code(G, "U1 — Brute force")
    u1a = ("<group name=\"local,authentication,\">\n"
           + rule_block(u1_xml, "100101") + "\n"
           + rule_block(u1_xml, "100102") + "\n"
           + "  … (see guide §5 U1)")
    s = T.content_slide(prs, "U1 — Count the burst (100101 → 100102)", SHORT, nxt(), TOTAL,
        "Stock rule 60122 matches logon failures and 60106 matches successes, but stock correlation keys on the static srcip field that Windows EventChannel does not populate — the address lives in win.eventdata.ipAddress, so Windows needs same_field. Rule 100101 narrows failures to logon types three and ten at level five — level one or higher by necessity, because level-zero matches cannot feed if_matched_sid. Rule 100102 counts the tenth match in three hundred seconds, pinned by two same_field constraints to one source and one account, at level ten.",
        f"{G} §5 U1", purpose="T1110.001 · Windows 4625 → 4624")
    T.code_panel(s, "local_rules.xml · wazuh.md §5 U1 (part 1 of 2)", wrap_code(u1a, 112),
                 T.MARGIN, T.CONTENT_Y + 0.08, T.CONTENT_W, 4.75, size=11)
    chip(s, VALIDATION)

    # 15 — U1 io-card: fixture in, 100103 out
    fixture_lines = [ln for ln in X.read(FIXTURE).strip().split("\n") if ln.strip()]
    ids = [json.loads(ln)["win"]["system"]["eventID"] for ln in fixture_lines]
    n_fail, n_ok = ids.count("4625"), ids.count("4624")
    u1b = rule_block(u1_xml, "100103") + "\n</group>"
    s = T.content_slide(prs, "U1 — Fixture in, level-14 out (100103)", SHORT, nxt(), TOTAL,
        "The fixture tests/wazuh/u1-windows-brute-force.log feeds ten failure lines and one success, in one logtest session so correlation state persists. Failures one to nine alert as rule 100101 at level five; the tenth triggers 100102 at level ten; the success fires 100103 at level fourteen, because if_sid 60106 selects the 4624, if_matched_sid with a six-hundred-second timeframe looks back for the pattern, and same_field requires the same source and account. A guessed password that worked is an incident. False positives: mistyping then remembering, helpdesk reset tests, stale service credentials later fixed.",
        f"{G} §5 U1 + {FIXTURE}", purpose="sample in → expected out")
    T.code_panel(s, "Rule 100103 · wazuh.md §5 U1 (part 2 of 2)", wrap_code(u1b, 62),
                 T.MARGIN, T.CONTENT_Y + 0.15, 6.3, 3.4, size=11.5)
    T._box(s, T.MARGIN + 6.6, T.CONTENT_Y + 0.15, T.CONTENT_W - 6.6, 3.4, radius=0.05)
    T._text(s, T.MARGIN + 6.85, T.CONTENT_Y + 0.32, T.CONTENT_W - 7.1, 0.4,
            "io-card · fixture → alerts", size=17, color=T.ACCENT, bold=True)
    T.bullets(s, [
        (f"In: ", f"{FIXTURE} — {n_fail}× 4625 + {n_ok}× 4624, svc-backup, 203.0.113.9."),
        ("Out: ", "1–9 → 100101 (L5) · 10th → 100102 (L10) · success → 100103 (L14)."),
        ("Tuning: ", "raise frequency; level-0 child for scanners; privileged variant lower."),
        ("SSH variant: ", "sshd fills static srcip/user, so same_srcip applies (100111/100112)."),
    ], x=T.MARGIN + 6.85, y=T.CONTENT_Y + 0.85, w=T.CONTENT_W - 7.1, size=15, gap=8)
    chip(s, VALIDATION)

    # 16 — U2 shadow-copy deletion
    u2_xml = X.first_code(G, "U2 — Shadow-copy")
    s = T.content_slide(prs, "U2 — Shadow-copy deletion (100201)", SHORT, nxt(), TOTAL,
        "U2 needs no decoder: Sysmon process creations already carry win.eventdata.commandLine. Stock rule 61603 selects Sysmon EID 1, and rule 100201 adds a PCRE2 field test covering vssadmin delete shadows, wmic shadowcopy delete, Win32_ShadowCopy deletion and Delete-ShadowCopy, at level fourteen — outside a backup window this command has essentially one author. The fixture expects exactly that alert with MITRE T1490. Allowlist backup software by parent image, account and window via a level-zero child, and be honest about the limit: obfuscated WMI or COM deletion needs companion rules.",
        f"{G} §5 U2", purpose="T1490 · Sysmon EID 1 via if_sid 61603")
    T.code_panel(s, "local_rules.xml · wazuh.md §5 U2", wrap_code(u2_xml, 102),
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 2.6, size=12)
    T.bullets(s, [
        ("Expected: ", "100201 (L14) — “Shadow-copy deletion attempt: vssadmin.exe Delete Shadows /all /quiet”."),
        ("Allowlist: ", "parent image + account + window, via level-0 child — never delete the detection."),
        ("Siblings: ", "bcdedit recoveryenabled no · wbadmin delete catalog — separate rules, one behaviour each."),
    ], y=T.CONTENT_Y + 3.05, size=17.5)
    chip(s, VALIDATION)

    # 17 — U3 TI IP match (decoder+CDB panel, rules in callout)
    u3_blocks = code_blocks("U3 — Outbound")
    u3_rules = u3_blocks[3]
    u3_callout = (rule_block(u3_rules, "100301") + "\n  … (see guide §5 U3)\n"
                  + rule_block(u3_rules, "100302"))
    s = T.content_slide(prs, "U3 — Outbound to a known-bad IP (100302)", SHORT, nxt(), TOTAL,
        "U3 is three artefacts. The decoder captures the firewall line into static fields — srcip, dstip, dstport — so the CDB lookup can use field dstip. The CDB list carries provenance in its values, with trailing-dot keys covering subnets. Rule 100301 groups allowed flows at level three; rule 100302 evaluates only those and looks up dstip with the IP-aware address_match_key at level twelve. The sample flow from 10.0.5.23 to 203.0.113.66 alerts; unlisted destinations stop at 100301. Lists load at analysisd start, so a changed list needs a restart and a must-match logtest proof.",
        f"{G} §5 U3", purpose="T1071.001 · decoder + CDB list + rules")
    T.code_panel(s, "Decoder + CDB list · wazuh.md §5 U3",
                 wrap_code(u3_blocks[1] + "\n<!-- etc/lists/ti-bad-ips -->\n" + u3_blocks[2], 56),
                 T.MARGIN, T.CONTENT_Y + 0.1, 6.1, 4.7, size=10.5)
    T.code_panel(s, "Rules 100301/100302 · wazuh.md §5 U3", wrap_code(u3_callout, 54),
                 T.MARGIN + 6.4, T.CONTENT_Y + 0.1, T.CONTENT_W - 6.4, 4.7, size=10.5)
    chip(s, VALIDATION)

    # 18 — Divider Part 4
    divider(prs, nxt(), 4, "Part 4 — Operations",
            "Alerts without a case object, TI pipelines, hunts and guarded response.",
            "Part four is operations: what an alert is when there is no native case object, how to route by level and let TheHive own the case, threat intelligence as a pipeline with expiry and restart proofs, the honest UEBA position for 4.x, three DQL hunts, and active response safety rules learned the expensive way. The theme of this part is assembly: Wazuh detects, and the case, enrichment and approval layers are systems you deliberately add around it.",
            f"{G} §6–§9, §11")

    # 19 — Alert container
    s = T.content_slide(prs, "The alert container: a document, not a case", SHORT, nxt(), TOTAL,
        "An alert is an indexer document — rule level, groups, agent name, MITRE tags, decoded fields — with no assignment, status or closure reason. Grouping is a view plus an external system of record: Wazuh detects, a webhook pushes level-twelve-plus alerts to Shuffle and TheHive, TheHive owns the case, and closure reasons feed tuning. Scoring is the rule level, full stop, so route by level: twelve-plus pages, ten to eleven same-day, seven to nine context, five and below telemetry. FIM and SCA ride the same agent: scheduled, realtime and whodata modes turn file changes into who-did-it evidence.",
        f"{G} §6")
    T.flow(s, ["Alert document\nindexer", "Webhook\nlevel 12+", "Shuffle\nenrich + approve",
               "TheHive case\nsystem of record", "Closure reasons\n→ tuning"],
           y=T.CONTENT_Y + 0.3, active=3, alt="Alert-to-case flow")
    T.bullets(s, [
        ("Route by level: ", "12+ pages · 10–11 same-day · 7–9 context · ≤5 telemetry."),
        ("Correlation limits: ", "no distinct-count, absence or joins in the rule engine — hunts and searches carry those."),
        ("FIM modes: ", "scheduled 12h · realtime · whodata (who changed it) — mass-change correlation for ransomware."),
        ("SCA: ", "CIS-derived checks as drift telemetry; alert on score drops, not a firehose."),
    ], y=T.CONTENT_Y + 2.4, size=18)

    # 20 — TI + UEBA
    s = T.content_slide(prs, "Threat intel + UEBA: honest limits", SHORT, nxt(), TOTAL,
        "Threat intelligence is thin at the centre and strong at the edges: CDB lists do IP-aware lookups as deny and allow lists, VirusTotal integration checks new-file hashes within its free quota, and MISP or commercial feeds export into CDB format on schedule. Run the feed as a pipeline — ingest with provenance, expire by rebuilding whole lists, deploy with a restart and a must-match logtest proof, measure match rate per feed value. UEBA: there is no native UEBA in 4.x — no per-user risk score or ML baselining in core. Never present a MITRE tag count as analytics coverage.",
        f"{G} §7–§8")
    two_col(s, "Threat intel", [
        "CDB lists: address_match_key, provenance in values",
        "Pipeline: ingest → expire → deploy (restart + proof) → measure",
        "VirusTotal on new-file hashes — mind the free quota †",
        "Expiry separates a TI programme from blocklist superstition",
    ], "UEBA", [
        "No native UEBA in 4.x — say it plainly, now",
        "First-seen logic + counting correlations approximate it",
        "Indexer analytics you build: distinct users, rare pairs",
        "Never present a <mitre> tag count as analytics coverage",
    ])
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 21 — Hunting DQL
    _raw = X.read(G)  # §9 hunt block contains "# H1" comments that end X.section early
    _sec9 = _raw[_raw.index("## 9. Threat hunting"):_raw.index("## 10. Dashboards")]
    hunts = re.search(r"```(\w*)\n(.*?)```", _sec9, re.S).group(2)
    s = T.content_slide(prs, "Hunting: three DQL starters", SHORT, nxt(), TOTAL,
        "Hunting is Discover search over alert and archive indices: DQL interactively, query DSL programmatically. Alerts carry decoded fields, so hunts are fielded from the start — the skill is field spelling per source, data.win.eventdata.ipAddress versus data.srcip. H1 scopes a brute-force success on the agent, H2 shapes password spraying by aggregating target accounts per source, and H3 finds shadow-copy neighbours by user. Distinct-counts, byte sums and absence checks stay as scheduled searches; forcing them into XML produces the pack's flagged approximations.",
        f"{G} §9", purpose="hunt → pattern → rule, if the counting engine can hold it")
    T.code_panel(s, "DQL hunts H1–H3 · wazuh.md §9", wrap_code(hunts, 102),
                 T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, 3.2, size=12.5)
    T.bullets(s, [
        ("Promote honestly: ", "rule if countable, else scheduled indexer search → logtest back-test → promote."),
        ("Archive hunting: ", "logall_json makes “every logon last week” answerable — bought with indexer storage."),
    ], y=T.CONTENT_Y + 3.65, size=17.5)

    # 22 — SOAR / active response
    s = T.content_slide(prs, "Automation: active response, safely", SHORT, nxt(), TOTAL,
        "Native automation is active response: a command block defines what runs, an active-response block defines when and where, and stateful responses revert after a timeout. Safety rules: never auto-block on low-fidelity rules — bind to specific high-confidence rule IDs, 100103, 100201 and 100302 here; allowlist management networks and the manager itself first; timeouts always; mind the srcip gap, because some Windows composite alerts carry the address only in win.eventdata.ipAddress; and account disable is a business decision requiring human approval through Shuffle. SOAR here is assembled, not built in — price the assembly.",
        f"{G} §11")
    T.flow(s, ["Alert\n100103 / 100201 / 100302", "Shuffle\nenrich", "Analyst\napproves",
               "Active response\n+ timeout rollback", "Case closes\nwith tuning note"],
           y=T.CONTENT_Y + 0.3, active=2, alt="Guarded active-response flow")
    T.bullets(s, [
        ("Bind to rule IDs, ", "not broad levels or groups, until precision is measured for weeks."),
        ("Allowlist first: ", "white_list with SOC jump hosts, VPN egress, the manager — skip the self-DoS rite of passage."),
        ("srcip gap: ", "test the full alert→script path per rule; parse alert JSON, don't assume fields."),
    ], y=T.CONTENT_Y + 2.4, size=18)

    # 23 — Divider Part 5
    divider(prs, nxt(), 5, "Part 5 — Night Shift",
            "The agent is the incident container until TheHive takes over.",
            "Part five replays Night Shift in Wazuh. The canonical facts: 203.0.113.9 brute-forces svc-backup on SRV-BACKUP01 from 02:10, fourteen failures, success at 02:13. Wazuh's shape differs from the commercial decks: there is no case object, so the agent-filtered timeline plus a webhook-created TheHive case become the investigation workspace, and Shuffle runs containment with human approvals. Watch the rule IDs and levels on the timeline: in Wazuh, routing and paging decisions are level decisions, made when the rule was written.",
            f"{G} §12")

    # 24 — Night Shift timeline
    s = T.content_slide(prs, "Night Shift in Wazuh", SHORT, nxt(), TOTAL,
        "At 02:14 Security events shows level-fourteen rule 100103 — brute-force logon succeeded, svc-backup from 203.0.113.9, success at 02:13 — above the level-ten pattern and the failure run from 02:10. The webhook has already opened a TheHive case; the case is now the system of record. Pivots find a 4672 special-privileges logon, then rule 100211 at level twelve fires on LSASS access at 02:16. Rule 100201 fires at 02:17 with a FIM burst corroborating from a second telemetry family, and 100302 catches egress to 203.0.113.66 at 02:19.",
        f"{G} §12")
    T.timeline(s, [
        ("02:10", "Failures begin: 203.0.113.9 → svc-backup"),
        ("02:13", "14th failure, then success"),
        ("02:14", "100103 (L14) — TheHive case via webhook"),
        ("02:16", "100211 (L12): LSASS access; 4672 pivot"),
        ("02:17", "100201 (L14): shadow-copy deletion + FIM burst"),
        ("02:19", "100302 (L12): 10.0.5.23 → 203.0.113.66"),
    ], y=T.CONTENT_Y + 1.5, alt="Night Shift timeline in Wazuh")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.9, T.CONTENT_W, 1.0,
            "Canonical facts: attacker 203.0.113.9 · host SRV-BACKUP01 (10.0.5.23) · 14 failures 02:10–02:13 · success 02:13.",
            size=16.5, color=T.MUTED)

    # 25 — Containment + lessons
    s = T.content_slide(prs, "Containment: two approved, one deferred", SHORT, nxt(), TOTAL,
        "Containment runs through a Shuffle playbook with three decisions. Two actions are approved: block both IPs — a stateful host block for 203.0.113.9 whose custom script parses win.eventdata.ipAddress from the alert JSON, plus a perimeter block for 203.0.113.66 — and disable svc-backup, human-approved because it runs production backups. One action is deferred: host isolation waits fifteen minutes for volatile evidence capture, with the approver recorded in the case. The lesson filed at closure: a privileged-account variant at frequency five would have paged at 02:11, and RDP exposure for service accounts is removed at the network layer.",
        f"{G} §12")
    T.metric_cards(s, [
        ("2 approved", "block both IPs · disable svc-backup", "human-approved; stateful block, allowlist-checked"),
        ("1 deferred", "host isolation +15 min", "volatile evidence first; approver in the case"),
        ("02:11", "counterfactual page", "privileged variant at frequency 5"),
    ], y=T.CONTENT_Y + 0.3, h=2.1)
    T.bullets(s, [
        ("Scoping: ", "H1 on the agent + 7-day svc-backup success hunt; queries recorded in the case."),
        ("Closure: ", "host rebuilt, account rotated, TI list gains 203.0.113.9 (rebuilt, restarted, logtest proof)."),
        ("Lesson: ", "no rule should catch what a firewall could have prevented — remove RDP exposure for service accounts."),
    ], y=T.CONTENT_Y + 2.9, size=18)

    # 26 — Roadmap + pitfalls
    headers, rows = X.md_table(G, "13. Implementation roadmap", 0)
    s = T.content_slide(prs, "Roadmap: 8 weeks, and the pitfalls", SHORT, nxt(), TOTAL,
        "The roadmap runs five phases over eight weeks: decisions expensive to change first — retention, ISM policy, agent groups, case-tool choice, the 4.x version pin — then foundations and priority ingestion, parsing validation with a fixture per source, detection hardening with a two-week false-positive baseline, and response with paging at level twelve-plus. The pitfalls are the ones this deck warned about: floods fixed with level-zero children, never-firing rules debugged phase by phase in logtest, wrong counts from same_srcip on Windows, and TI lists that need a restart to take effect.",
        f"{G} §13–§14")
    T.table(s, ["Phase", "Weeks", "Exit criteria"],
            [[clean(r[0]), clean(r[1]), clean(r[3])] for r in rows],
            col_widths=[2.4, 1.1, 3.2], y=T.CONTENT_Y + 0.1, font=13.5, header_font=14, row_h=0.5,
            alt="Eight-week implementation roadmap")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.35, T.CONTENT_W, 1.6,
            "Pitfalls: flood → level-0 child · never fires → logtest phase by phase · wrong counts → same_field · TI unchanged → restart + must-match proof · silence is an incident.",
            size=16.5, color=T.MUTED, line_spacing=1.2)

    # 27 — Accuracy + migration
    s = T.content_slide(prs, "Accuracy notes + migration", SHORT, nxt(), TOTAL,
        "Accuracy first: this guide targets 4.x, the 4.14 line at verification, and describes no 5.x features. Current 4.x docs list same_srcip while some stock rules use same_source_ip for the same static field — confirm in your ruleset. CDB lists load at analysisd start, so updates need a restart or reload. Base SIDs drift between versions: re-confirm each parent in your installed ruleset before relying on it. Migration: YARA-L threshold and sequence shapes map, entity risk does not; QRadar reference sets become CDB lists and offenses become case grouping; FortiSIEM CMDB conditions approximate with agent groups and critical-asset lists. Migrate detections as ideas with fixtures.",
        f"{G} §5, §15")
    two_col(s, "Accuracy notes †", [
        "4.x target (4.14 line at verification); no 5.x features",
        "same_srcip vs same_source_ip — confirm in your ruleset",
        "CDB lists load at analysisd start: restart to reload",
        "Base SIDs drift — re-confirm parents before relying on them",
    ], "Migration one-liners", [
        "From SecOps: threshold/sequence shapes map; entity risk doesn't",
        "From QRadar: reference sets → CDB; offenses → case grouping",
        "From FortiSIEM: CMDB conditions → agent groups + asset lists",
        "Never translates: data-model guarantees — migrate with fixtures",
    ])
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.85)

    # 28 — Interview angles + closing
    s = T.content_slide(prs, "Interview angles + closing", SHORT, nxt(), TOTAL,
        "Close by practising aloud. Decoder versus rule: a decoder turns a raw line into named fields, a rule is a condition over those fields assigning a level — debugging order is decoder first. Correlation in Wazuh: count first, then sequence, with same_field on Windows. No case object: alerts are indexer documents, the case lives in TheHive created by webhook, and Shuffle runs approved containment — the SIEM detects, the case tool remembers. Then go deeper: the Wazuh rule pack, deck six for dialect translation, and a good first issue in CONTRIBUTING.md.",
        f"{G} §1, §5, §12 (Interview angles)")
    T.card_grid(s, [
        ("Q: Decoder vs rule?", "Decoder makes fields; rule assigns a level over them. Debug decoder first — if the field isn't extracted, no rule can see it."),
        ("Q: Correlation in Wazuh?", "Count, then sequence: frequency/timeframe over if_matched_sid, lookback on the success; same_field for Windows win.eventdata.*."),
        ("Q: No case object?", "Agent-filtered timeline in Wazuh; TheHive case via webhook is the record; Shuffle enriches and runs approved containment."),
    ], cols=3, y=T.CONTENT_Y + 0.15, h=2.5)
    T.card_grid(s, [
        ("Repo", "soc-siem-fundamentals. Guide: wazuh.md. Licence: MIT."),
        ("Go deeper", "rules/wazuh.md + tests/wazuh/ fixtures. Next: Deck 06 Detection Engineering."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Add a logtest fixture."),
        ("Interview angle", "“Risks of active response?” — rule IDs, allowlist, human approval."),
    ], cols=4, y=T.CONTENT_Y + 2.85, h=1.9)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.4,
            "Sister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=14, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
