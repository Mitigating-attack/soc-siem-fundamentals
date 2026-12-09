"""Deck 01 — Google SecOps: UDM, YARA-L and Hunting Backwards.

Outline: presentations/DESIGN.md §2.0 skeleton + Deck 01 table.
All numbers and code are pulled from the guide at build time
(extract.py); speaker notes end with the source file + section.
Night Shift uses the canonical harmonised facts.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
import theme as T
import extract as X

SHORT = "01 · Google SecOps"
TOTAL = 34
G = "guides/siem-platforms/google-secops.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"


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


def chip(slide, text, x=None, y=None):
    x = T.W - T.MARGIN - 3.4 if x is None else x
    y = T.CONTENT_Y + T.CONTENT_H - 0.55 if y is None else y
    T._box(slide, x, y, 3.4, 0.42, fill=T.BG, line=T.ACCENT, line_w=1.25, radius=0.5)
    T._text(slide, x, y + 0.06, 3.4, 0.3, text, size=11.5, color=T.ACCENT, bold=True, align=PP_ALIGN.CENTER)


def elide_blocks(code, sec_label, blocks=("meta:", "outcome:"), dedent=0):
    """Drop whole named blocks, replacing each with an explicit elision line."""
    lines = code.rstrip("\n").split("\n")
    out, i = [], 0
    while i < len(lines):
        ln = lines[i]
        hit = next((b for b in blocks if ln.strip() == b), None)
        if hit:
            out.append(f"  {hit} … (see guide §{sec_label})")
            i += 1
            while i < len(lines) and (lines[i].startswith("    ") or lines[i].strip() == ""):
                if lines[i].strip() == "":
                    i += 1
                    break
                i += 1
            continue
        if ln.strip() == "":
            i += 1
            continue
        out.append(ln)
        i += 1
    if dedent:
        out = [ln[dedent:] if ln.startswith(" " * dedent) else ln for ln in out]
    return "\n".join(out)


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "01", "Google SecOps: UDM, YARA-L and Hunting Backwards",
                  "Analysts and detection engineers new to SecOps · Last verified 2026-12",
                  "Welcome to the Google SecOps deck. By the end you will be able to read UDM events, write the three core detections in YARA-L 2.0, and know what to check before trusting any of it. Everything here comes from one guide, and every slide names its section in the notes, so you can verify each number and each code line yourself. The deck follows the shared platform skeleton: platform, data, detection, operations, the Night Shift incident, and adoption.",
                  f"{G} (intro)")
    n = 1

    # 2 — Promise + agenda
    s = T.content_slide(prs, "Promise and agenda", SHORT, nxt(), TOTAL,
        "The promise is practical: read UDM, write three detections, and operate them honestly. Six parts carry us there. Platform covers architecture, licensing mechanics and integration paths. Data explains parsing and the noun-role model that breaks the most rules. Detection builds U1, U2 and U3 line by line. Operations covers correlation, threat intelligence, UEBA, hunting and SOAR. Night Shift replays one incident end to end. Adopt closes with the roadmap, pitfalls and what changes.",
        f"{G} (intro) + presentations/DESIGN.md §2.0")
    T.quote(s, "You'll read UDM, write the three core detections in YARA-L, and know what to check before trusting any of it.",
            T.MARGIN, T.CONTENT_Y + 0.2, T.CONTENT_W, size=22)
    T.card_grid(s, [
        ("Part 1 · Platform", "Architecture, licensing mechanics, four integration paths."),
        ("Part 2 · Data", "Parsing into UDM; principal, target and the other nouns."),
        ("Part 3 · Detection", "YARA-L anatomy, then U1, U2 and U3 with sample input and output."),
        ("Part 4 · Operations", "Cases, GTI and ATI, UEBA, hunting, retrohunt, SOAR."),
        ("Part 5 · Night Shift", "One incident at 02:10, contained with MTTD 4 min and MTTC 9 min."),
        ("Part 6 · Adopt", "Eight-week roadmap, pitfalls, migration and interview angles."),
    ], cols=3, y=T.CONTENT_Y + 1.65, h=3.3)

    # 3 — At a glance
    s = T.content_slide(prs, "Google SecOps at a glance", SHORT, nxt(), TOTAL,
        "Three facts frame the whole platform. Deployment is cloud SaaS only: there is no on-prem SecOps, your tenant lives in a Google Cloud region, and what you deploy is the collection tier of forwarders and gateways. The data model is UDM, strict and entity-centric, built around principal and target nouns. The detection language is YARA-L 2.0, declarative and multi-event, so one rule joins several events on placeholders. The repo holds 137 explained detections and 44 platform implementations, 14 of them in YARA-L.",
        f"{G} (At a glance)")
    T.metric_cards(s, [
        ("Cloud SaaS", "Deployment", "forwarders and collectors on-prem; no on-prem SecOps"),
        ("UDM", "Data model", "strict, entity-centric: principal / target"),
        ("YARA-L 2.0", "Detection language", "declarative, multi-event correlation"),
    ], y=T.CONTENT_Y + 0.6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.4, T.CONTENT_W, 1.3,
            "Repo context: 137 explained detections across 10 packs · 44 platform implementations counted separately (YARA-L 14 · QRadar 10 · FortiSIEM 10 · Wazuh 10).",
            size=18, color=T.MUTED, line_spacing=1.2)

    # 4 — Shines / hurts
    s = T.content_slide(prs, "Where it shines, where it hurts", SHORT, nxt(), TOTAL,
        "SecOps shines where the cloud model pays off: long, fast-searchable retention makes retrohunting routine, one normalized model means a single rule covers every vendor producing that event type, Google Threat Intelligence matches indicators retroactively, and SIEM and SOAR share the same entity model. It hurts where the model costs you: data leaves your network, which some residency rules constrain; YARA-L and UDM are proprietary, so rules do not port without translation; parser coverage for obscure on-prem gear is thinner; and entitlements vary by package, so every feature claim needs an in-our-tier check.",
        f"{G} (Where it shines / where it hurts)")
    T.card_grid(s, [
        ("Where it shines", "Long searchable retention → routine retrohunt · one model, one rule per behaviour · GTI (Mandiant + VirusTotal) retro-matching · SIEM and SOAR share entities."),
        ("Where it hurts", "Data leaves your network · YARA-L and UDM are proprietary · thinner parsers for obscure on-prem gear · “SecOps has X” needs “…in our tier?”"),
    ], cols=2, h=3.6)

    # 5 — Divider Part 1
    divider(prs, nxt, 1, "Part 1 — Platform",
            "What you will learn: how data flows, how licensing meters, and the four paths data takes in.",
            "Part one is the platform itself. We will trace data from sources through forwarders and feeds into ingestion, parsing, detection and cases. Then licensing mechanics — how the platform meters, never prices — and the four integration paths with their failure modes. These three slides decide whether everything later in the deck can work at all, because detections are only as good as the data that reaches them.",
            f"{G} §1–§3")

    # 6 — Architecture
    s = T.content_slide(prs, "Architecture: sources to cases", SHORT, nxt(), TOTAL,
        "Data flows through four stages. Ingestion stores raw logs arriving via forwarders, feeds, APIs or native Google Cloud export. Normalization converts each raw log into UDM, so a Windows logon and an Okta logon look structurally identical. Detection runs YARA-L rules, Google-curated detections and threat-intelligence matching over that stream. Investigation and response use entity timelines, graphs, cases and playbooks. The SIEM core was originally called Chronicle, and that name still lives in APIs and IAM roles such as roles/chronicle dot admin.",
        f"{G} §1")
    T.flow(s, ["Sources", "Forwarders (Bindplane) / Feeds", "Ingestion (raw)", "CBN parsers → UDM", "YARA-L + curated + ATI", "Cases (SOAR)"],
           y=T.CONTENT_Y + 1.0, active=4, alt="SecOps architecture flow from sources to cases")
    T.bullets(s, [
        ("Side branches: ", "UDM search and retrohunt read the parsed stream; entity risk feeds UEBA."),
        ("Two halves, one console: ", "a detection opens a case showing the same underlying events."),
        ("“Chronicle” persists ", "in APIs and roles/chronicle.* — expect the old name in docs."),
    ], y=T.CONTENT_Y + 3.1, size=19)

    # 7 — Licensing
    s = T.content_slide(prs, "Licensing and cost model: mechanics only", SHORT, nxt(), TOTAL,
        "This slide describes mechanics, never prices. SecOps is sold in packages — historically Standard, Enterprise and Enterprise Plus — with entitlements such as Applied Threat Intelligence, BigQuery export, UEBA depth and retention varying by tier, so verify current tier names and contents against your contract. Cost drivers in practice are ingestion volume, egress to Google, retention beyond the historical default of about twelve months searchable, and entitlement surprises. The classic traps are debug syslog, org-wide cloud data-plane logs, duplicate copies, and sampling sources that rules count, which breaks thresholds.",
        f"{G} §2")
    T.bullets(s, [
        ("Packages (historically Standard / Enterprise / Enterprise Plus) ", "— entitlements vary by tier."),
        ("Cost drivers: ", "ingestion volume, egress, retention (~12 months default historically), entitlement surprises."),
        ("Traps: ", "debug syslog, org-wide data-plane logs, duplicate copies, sampling counted sources."),
        ("Confirm how your contract meters ", "before modelling cost; never quote prices from memory."),
    ], size=19)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.15)

    # 8 — Integration mechanisms
    headers, rows = X.md_table(G, "3. Integration mechanisms", 0)
    s = T.content_slide(prs, "Integration mechanisms: four paths", SHORT, nxt(), TOTAL,
        "Most data arrives by one of four paths, and real deployments use all four. Forwarders and collectors, based on Bindplane, serve on-prem servers and syslog appliances, and you run them, so silent agent death is your failure mode. Console-managed feeds pull SaaS APIs and cloud buckets; expired credentials are the risk there. The ingestion API serves custom apps and middleware. Native Google Cloud ingestion covers GCP audit logs and Workspace. For every path, ask the same question: are we receiving raw telemetry, or only vendor alerts?",
        f"{G} §3")
    T.table(s, ["Path", "Best for", "Who runs it", "Main failure mode"],
            [[clean(c) for c in r] for r in rows],
            col_widths=[1.7, 2.0, 1.2, 2.0], font=14.5,
            alt="Four SecOps integration paths with failure modes")

    # 9 — Divider Part 2
    divider(prs, nxt, 2, "Part 2 — Data",
            "What you will learn: how a raw 4625 becomes UDM, and why noun roles break rules.",
            "Part two is data. We will take one failed Windows logon, event 4625, and map it into UDM field by field. Then the big idea of this platform: noun roles — principal, target, src, intermediary, observer and about. This is the concept that breaks the most rules, including one in our own pack, so we give it a full slide and a concrete trap to avoid.",
            f"{G} §4")

    # 10 — 4625 in UDM
    _, mrows = X.md_table(G, "4.3 Mapping", 0)
    pick = [0, 2, 9, 11]
    code = "\n".join(f"{clean(mrows[i][0])}  ->  {clean(mrows[i][1])}" for i in pick)
    code = 'metadata.event_type = "USER_LOGIN"\n' + code + '\nsecurity_result.action = "BLOCK"'
    s = T.content_slide(prs, "Parsing: the 4625 event in UDM", SHORT, nxt(), TOTAL,
        "A failed logon becomes a USER_LOGIN event whose security result action is BLOCK — some parsers use FAIL, so check yours. The account being authenticated lands in target dot user dot userid, the source address in principal dot ip, and the vendor event ID in metadata dot product_event_type. That last field is a string: compare it to the quoted 4625, not the number. Parsers are written in CBN, and the house rule is parsing before normalization: cut fields faithfully first, then map semantics, so principal dot ip is the actor's address, not just an IP that appears in the log.",
        f"{G} §4.1 + §4.3 + {COMMON} §B", purpose="4625 → UDM field mapping")
    T.code_panel(s, "UDM mapping · google-secops.md §4.3", code,
                 T.MARGIN, T.CONTENT_Y + 0.15, 7.0, 3.4, size=13.5)
    cx = T.MARGIN + 7.4
    T._box(s, cx, T.CONTENT_Y + 0.15, T.CONTENT_W - 7.4, 3.4, radius=0.06)
    T._text(s, cx + 0.25, T.CONTENT_Y + 0.35, T.CONTENT_W - 7.9, 0.5, "Watch out", size=18, color=T.ACCENT, bold=True)
    T._text(s, cx + 0.25, T.CONTENT_Y + 0.9, T.CONTENT_W - 7.9, 2.4,
            "metadata.product_event_type is a string: compare \"4625\", not 4625.\n\nFailed logons usually map to BLOCK; some parsers use FAIL — check yours.",
            size=16, line_spacing=1.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 1.0,
            "CBN parsers: default first, parser extension second, custom parser last — a custom parser stops receiving Google's fixes.",
            size=17, color=T.MUTED)

    # 11 — Noun roles
    _, nrows = X.md_table(G, "4.2 Noun roles", 0)
    s = T.content_slide(prs, "The big idea: UDM noun roles", SHORT, nxt(), TOTAL,
        "Every UDM noun — principal, target, src, intermediary, observer, about — shares the same structure of hostname, IP, user and process. What differs is the role. Principal is the actor who initiated; target is the object acted on. In a process launch, the newly launched process is target dot process and the parent is principal dot process. A rule looking for vssadmin in the principal's command line fires only when vssadmin spawns something, which is essentially never. Our own pack had exactly this bug, fixed in rule 6. Verify each critical source against samples.",
        f"{G} §4.2")
    T.table(s, ["Noun", "Meaning", "Logon example", "Process-launch example"],
            [[clean(r[0]), clean(r[1]), clean(r[2]), clean(r[3])] for r in nrows],
            col_widths=[1.1, 2.0, 2.0, 2.2], font=14,
            alt="UDM noun roles with logon and process-launch examples")

    # 12–17 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: from raw log to UDM event", SHORT, nxt(), TOTAL,
        "Before the rule language, fix the pipeline in plain words. Collect: forwarders, feeds and APIs deliver raw logs, and ingestion stores them as received. Parse: a CBN filter pipeline cuts each raw log into fields. UDM: the fields are mapped into one normalized event — metadata, nouns such as principal and target, and a security result verdict. Enrich: asset and identity context, GeoIP and threat-intelligence matches are attached on top. Rule: YARA-L predicates run over the UDM stream, never over raw text. Why it matters: one rule per behaviour instead of one per vendor, and joins across identity, endpoint and network become possible because the fields mean the same thing everywhere.",
        f"{G} §4.1 + §4.4")
    T.flow(s, ["Collect", "Parse (CBN)", "UDM event", "Enrich", "Rule (YARA-L)"],
           y=T.CONTENT_Y + 0.35, active=2, alt="From raw log to UDM event to rule")
    T.bullets(s, [
        ("Collect — ", "Bindplane agent on SRV-BACKUP01 reads the Security channel → forwarder → tenant; the raw 4625 is stored as received."),
        ("Parse (CBN) — ", "a filter pipeline cuts raw text into fields: this is the account, that is the source address."),
        ("UDM event — ", "every log becomes the same shape: what kind of event (metadata), who did it (principal), to what (target), what happened (security_result)."),
        ("Enrich — ", "asset/identity context, GeoIP and TI matches attached on top of UDM."),
        ("Rule — ", "YARA-L predicates run over UDM, never over raw text — the 4625 below is the worked example."),
    ], y=T.CONTENT_Y + 2.2, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: one rule per behaviour, not one per vendor — fields mean the same thing everywhere.",
            size=17.5, color=T.MUTED)

    _, wrows = X.md_table(G, "4.3 Mapping", 0)
    wmap = {clean(r[0]): (clean(r[1]), clean(r[2])) for r in wrows}
    s = T.content_slide(prs, "UDM walkthrough: the 4625 event", SHORT, nxt(), TOTAL,
        "Walk the Night Shift 4625 through the mapping table. TargetUserName, the account being authenticated, becomes target dot user dot userid with value svc-backup. The source address becomes principal dot ip, 203.0.113.9 — principal is the actor. EventID becomes metadata dot product_event_type, and it is a string, so compare the quoted 4625, not the number. The failure result becomes security result action BLOCK, though some parsers use FAIL, so check yours. The host is target dot hostname for a logon to a host: SRV-BACKUP01. Above all of it, metadata dot event_type is USER_LOGIN. Why it matters: put the account in the wrong noun and every rule that joins on it silently misses.",
        f"{G} §4.1 + §4.3")
    T.table(s, ["Raw / generic field", "Value in this event", "UDM field", "Note"],
            [["(event kind)", "failed logon", "metadata.event_type = \"USER_LOGIN\"", "specific type, not GENERIC_EVENT"],
             ["TargetUserName", "svc-backup", wmap["TargetUserName (logons)"][0], wmap["TargetUserName (logons)"][1]],
             ["source_ip (IpAddress)", "203.0.113.9", wmap["source_ip"][0], "the actor's address"],
             ["EventID", "4625", wmap["EventID"][0], wmap["EventID"][1]],
             ["action / result", "failure", wmap["action/result"][0] + " = \"BLOCK\"", "some parsers use FAIL — check yours"],
             ["hostname", "SRV-BACKUP01", "target.hostname", "logons to a host → target"]],
            col_widths=[1.5, 1.3, 2.2, 2.0], font=13.5, header_font=14.5, row_h=0.6,
            alt="The 4625 event mapped field by field into UDM")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 0.9,
            "Why it matters: the account in the wrong noun, or \"4625\" compared as a number, and rules silently stop matching.",
            size=18, line_spacing=1.2)

    _, trows2 = X.md_table(G, "4.4 Parsers", 0)
    s = T.content_slide(prs, "Normalization via CBN parsers", SHORT, nxt(), TOTAL,
        "Parsers are written in CBN, Configuration-Based Normalization: a Logstash-style filter pipeline — grok, json, kv, xml, csv, date, mutate, conditionals — that builds a UDM event and merges it into the output. Three tiers. The default parser is Google-maintained and always the starting point. A parser extension is a small add-on that fills or overrides specific fields while keeping Google's updates. A custom parser replaces everything, and you stop receiving Google's fixes. Rule of thumb: extension first, custom last. Test parsers like code: collect 20 to 50 raw samples per log type, write expected UDM values for rule-critical fields, validate in the parser editor, stage against live traffic, and re-run samples after every vendor upgrade.",
        f"{G} §4.4")
    T._text(s, T.MARGIN, T.CONTENT_Y + 0.05, T.CONTENT_W, 0.75,
            "CBN = a filter pipeline (grok · json · kv · xml · csv · date · mutate) that builds a UDM event and merges it into the output. Parsing before normalization: cut fields faithfully, then map semantics.",
            size=17.5, line_spacing=1.2)
    T.table(s, ["Tier", "What it is", "When to use it", "Ownership cost"],
            [[clean(c) for c in r] for r in trows2],
            col_widths=[1.3, 2.4, 2.2, 1.6], y=T.CONTENT_Y + 0.95, font=14, header_font=14.5, row_h=0.68,
            alt="Three CBN parser tiers")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.55, T.CONTENT_W, 1.6,
            "Parser testing workflow — treat parsers like code:\n1. Collect 20–50 raw samples per log type (success/failure, empty fields, odd timestamps)   2. Write expected UDM values for rule-critical fields   3. Validate in the parser editor (specific event_type, right nouns)   4. Stage against live traffic; compare field population   5. Re-run samples after every vendor upgrade.\nWhy it matters: extension first, custom last — a custom parser stops receiving Google's fixes.",
            size=16, line_spacing=1.25)

    u1full = X.first_code(G, "5.6 Worked example U1")
    _lines = u1full.strip("\n").split("\n")
    _ev = _lines.index("  events:")
    _oc = _lines.index("  outcome:")
    u1a = "\n".join([_lines[0], "  meta: … (author, severity, T1110.001 — see guide §5.6)"] + _lines[_ev:_oc]).rstrip()
    assert len(u1a.split("\n")) <= 18, u1a
    s = T.content_slide(prs, "YARA-L anatomy: U1 line by line (1/2)", SHORT, nxt(), TOTAL,
        "Read U1 top to bottom. Two event variables, fail and ok, are both USER_LOGIN events split by security result action: BLOCK for failures, ALLOW for the success. The placeholder user joins them on target dot user dot userid, the account being authenticated — both events must name the same account. The timestamp predicate forces the success to come after the failures; without it, a success before the burst would still match. Match groups the placeholder over ten minutes, so all of this is evaluated per user per window. That join is correlation in miniature: two separate events become one story about one account. Note the key: SecOps groups on the user alone, so guessing from many addresses still counts, while the other dialects also key on the source. Meta carries the ATT&CK technique IDs, T1110.001 here, that tooling reads for coverage — an ID is a claim, not proof of coverage.",
        f"{G} §5.1 + §5.6", purpose="events + match: two variables, one placeholder join")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.6 (events + match)", u1a,
                 T.MARGIN, T.CONTENT_Y + 0.05, 7.6, 4.95, size=12)
    T.bullets(s, [
        ("$fail / $ok — ", "two event variables, both USER_LOGIN, split by security_result.action (BLOCK vs ALLOW)."),
        ("$user placeholder — ", "joins both events on target.user.userid: same account, or no match."),
        ("Timestamp predicate — ", "success must come after the failures, not just inside the window."),
        ("match $user over 10m — ", "everything is grouped per user per 10-minute window."),
        ("Keyed on user only — ", "failures from many IPs still count; $source_ips shows one source or many. Other dialects key on user + source."),
    ], x=T.MARGIN + 8.0, y=T.CONTENT_Y + 0.2, w=4.1, size=14.5, gap=6)

    _cond = _lines.index("  condition:")
    u1b = "\n".join(_lines[_oc:]).rstrip()
    s = T.content_slide(prs, "YARA-L anatomy: U1 line by line (2/2)", SHORT, nxt(), TOTAL,
        "Outcome computes what the detection carries. With a match section, outcomes must be aggregations, so the constant risk score is wrapped as max of 80. The failed count uses count_distinct on the event ID, because a plain count in a multi-event join can inflate when joins multiply rows. Source IPs are collected with array_distinct so the analyst sees where the failures came from. The condition then requires both event variables and at least ten distinct failures. Tuning follows the section 5.5 order — tighten logic, reference-list exclusion, threshold, labels — with the jump-host knob not $fail.principal.ip in cidr %soc_jump_hosts; precision under thirty percent for two months means rework. Sample in: twelve 4625 events for svc-backup from 203.0.113.9 in four minutes, then one 4624. Out: one detection, failed count twelve, risk eighty — the high-confidence band, so it alerts directly.",
        f"{G} §5.1 + §5.3 + §5.6", purpose="outcome + condition: aggregate, count distinctly, threshold")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.6 (outcome + condition)", u1b,
                 T.MARGIN, T.CONTENT_Y + 0.05, 7.6, 2.6, size=12.5)
    T.bullets(s, [
        ("count_distinct — ", "count each failure once — the join can list one failure several times."),
        ("$risk_score = max(80) — ", "once grouped, every output is a group total — even a fixed 80. 80 = high-confidence band."),
        ("condition — ", "both $fail and $ok AND ≥10 distinct failures. 9 + success → none; 12, no success → none."),
    ], x=T.MARGIN + 8.0, y=T.CONTENT_Y + 0.15, w=4.1, size=15, gap=6)
    T.card_grid(s, [
        ("Sample in", "12× Windows 4625 for svc-backup from 203.0.113.9 in 4 minutes, then one 4624."),
        ("Expected out", "One detection · $failed_count = 12 · $source_ips = [203.0.113.9] · risk 80."),
        ("Why 80 matters", "Risk bands: 80–100 alerts directly; 10–40 contributors never page alone (§5.3). Tuning (§5.5): tighten → exclusion → threshold → labels."),
    ], cols=3, y=T.CONTENT_Y + 2.95, h=2.0)

    s = T.content_slide(prs, "Entity graph, risk scoring, retrohunt", SHORT, nxt(), TOTAL,
        "Three concepts turn single detections into a system. The entity graph holds context records — indicators, assets, identities — that rules can join against: in U3, a DNS event joins a DOMAIN_NAME entity on the domain placeholder, so the rule matches context, not just events. Risk scoring aggregates weak signals instead of paging on each: contributors score 10 to 40 and never alert alone, 50 to 70 is suspicious, alerting only with corroboration or on a critical asset, 80 to 100 is high confidence; U1's 80 alerts directly, and if everything scores 90, nothing does. Retrohunt runs a saved rule over history with identical semantics, and its results are detections, not alerts, so nobody gets paged: a new IOC set is hunted over the campaign period plus or minus 30 days, a new rule over 30 to 90 days for precision. After a parser fix, retrohunt the broken period — but retrohunt searches stored UDM, so events stored with bad fields need re-normalising first; verify current behaviour.",
        f"{G} §5.3 + §5.8 + §9")
    T.card_grid(s, [
        ("Entity graph",
         "U3: a NETWORK_DNS event joins a DOMAIN_NAME entity ($ioc.graph…) on the $domain placeholder, grouped by host + domain over 1h.\n\nWhy it matters: the rule fires on event + known-bad context together — a match is a priority lead, not a verdict."),
        ("Risk scoring",
         "Bands: 10–40 contributor (never alerts alone) · 50–70 suspicious (alerts only with corroboration or on a critical asset) · 80–100 high confidence (alerts directly). U1 scores 80.\n\nWhy it matters: contributors build entity risk instead of paging; if everything scores 90, nothing does."),
        ("Retrohunt",
         "A saved rule re-runs over history; results are detections, not alerts. New IOC → campaign period ±30 days. New rule → 30–90 days for precision.\n\nWhy it matters: after a parser fix, retrohunt the broken period — but it searches stored UDM; mis-parsed events need re-normalising first (verify current)."),
    ], cols=3, h=4.6)

    # 18 — Divider Part 3
    divider(prs, nxt, 3, "Part 3 — Detection",
            "What you will learn: YARA-L anatomy, then U1, U2 and U3 exactly as the guide writes them.",
            "Part three is detection. First the anatomy of a YARA-L rule and its five shapes. Then the three shared detections: U1, brute force followed by success; U2, shadow-copy deletion; and U3, a threat-intelligence indicator match. Code on these slides is extracted from the guide at build time, with whole blocks elided only where a line says so. Technique IDs follow the repo's ATT&CK v20 pin.",
            f"{G} §5")

    # 19 — Anatomy
    anatomy = X.first_code(G, "5.1 Anatomy")
    s = T.content_slide(prs, "YARA-L anatomy and rule shapes", SHORT, nxt(), TOTAL,
        "A YARA-L rule has six blocks. Meta documents the rule, including the ATT&CK technique IDs tooling reads for coverage — this repo pins ATT&CK v20, because IDs move between releases. Events hold predicates over UDM records, joined by placeholders. Match groups placeholders over a time window, historically capped near forty-eight hours. Outcome computes per-detection variables, which must be aggregations when a match section exists. Condition states what must hold. Five shapes cover the work: single-event, multi-event, aggregation, entity-joined, and composite rules over prior detections.",
        f"{G} §5.1–§5.2", purpose="rule { meta / events / match / outcome / condition / options }")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.1", anatomy,
                 T.MARGIN, T.CONTENT_Y + 0.15, 7.2, 2.9, size=13)
    T.bullets(s, [
        ("Single-event ", "— atomic behaviours."),
        ("Multi-event ", "— sequences joined by placeholders."),
        ("Aggregation ", "— spraying, beaconing, volume."),
        ("Entity-joined ", "— IOC and privileged scoping."),
        ("Composite † ", "— rules over prior detections."),
    ], x=T.MARGIN + 7.6, y=T.CONTENT_Y + 0.15, w=4.5, size=16, gap=6)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 3.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.5, T.CONTENT_W, 1.2,
            "Placeholders join events ($user, $src_ip) · count_distinct avoids join-inflated counts · $risk_score feeds entity risk. ATT&CK pin: v20.",
            size=17, color=T.MUTED, line_spacing=1.2)

    # 20 — U1 code
    u1 = elide_blocks(X.first_code(G, "5.6 Worked example U1"), "5.6")
    _u1 = [ln for ln in u1.split("\n") if "event_timestamp" not in ln]
    _u1.insert(9, "    // timestamp predicate: success after failures (see guide §5.6)")
    u1 = "\n".join(_u1)
    assert len(u1.split("\n")) <= 18, u1
    s = T.content_slide(prs, "U1: brute force → success (T1110.001)", SHORT, nxt(), TOTAL,
        "U1 is a multi-event rule. Two event variables, fail and ok, are both USER_LOGIN events split by security result action. The placeholder user joins them on target dot user dot userid, the account being authenticated. A timestamp predicate forces the success after the failures. Match groups per user over ten minutes, and the condition requires at least ten distinct failures, counted with count_distinct so joins cannot inflate the number. The outcome block, elided here, sets the failed count, source IPs and a risk score of eighty. Validation status: syntax-reviewed.",
        f"{G} §5.6", purpose="Multi-event join on $user · ATT&CK v20: T1110.001")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.6", u1,
                 T.MARGIN, T.CONTENT_Y + 0.05, 7.6, 4.95, size=12)
    T.bullets(s, [
        ("$user joins ", "both events on target.user.userid."),
        ("Timestamp predicate ", "forces success after failures."),
        ("count_distinct ", "avoids join-inflated counts."),
        ("Outcome (elided): ", "$failed_count, $source_ips, risk 80."),
    ], x=T.MARGIN + 8.0, y=T.CONTENT_Y + 0.2, w=4.1, size=16, gap=8)
    chip(s, "syntax-reviewed")

    # 21 — U1 io
    s = T.content_slide(prs, "U1: sample in, expected out", SHORT, nxt(), TOTAL,
        "The guide's sample input is twelve Windows 4625 events for svc-backup from 203.0.113.9 in four minutes, then one 4624 success. Expected output is one detection with a failed count of twelve and risk eighty. False positives come from stale saved credentials retrying on a second device, and expired service-account passwords. Tuning knobs: raise the threshold from ten to twenty for noisy estates, widen the window from ten to thirty minutes for slow guessing, and exclude jump hosts with a reference list. A spray variant joins on principal IP instead of user.",
        f"{G} §5.6")
    T.card_grid(s, [
        ("In", "12× 4625 for svc-backup from 203.0.113.9 in 4 min, then one 4624."),
        ("Out", "One detection · $failed_count = 12 · risk 80."),
        ("False positives", "Stale saved credentials; expired service-account passwords retrying."),
        ("Tuning knobs", "Threshold 10→20 · window 10m→30m · exclude %soc_jump_hosts. Spray variant: join on principal.ip."),
    ], cols=4, h=3.4)
    chip(s, "syntax-reviewed")

    # 22 — U2 code
    u2 = elide_blocks(X.first_code(G, "5.7 Worked example U2"), "5.7", dedent=2)
    u2 = u2.replace("condition:\n$e", "condition: $e").replace("condition:\n  $e", "condition: $e")
    assert len(u2.split("\n")) <= 18, u2
    s = T.content_slide(prs, "U2: shadow-copy deletion (T1490)", SHORT, nxt(), TOTAL,
        "U2 is a single-event rule on process launches. The command line lives on target dot process, the launched process, while the parent you allowlist is principal dot process — the noun-role lesson from part two, applied. Six regex alternatives cover vssadmin delete and resize, wmic, Win32 ShadowCopy, wbadmin and bcdedit, kept intact on this slide. The bracketed quote pattern catches quoted invocations. Attackers also use caret insertion such as v-caret-ssadmin; if your telemetry logs the raw cmd string, add a companion rule or normalize carets in a parser extension. Risk is ninety-five: pair it with rehearsed host isolation.",
        f"{G} §5.7", purpose="Single-event · command line on target.process")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.7", u2,
                 T.MARGIN, T.CONTENT_Y + 0.05, T.CONTENT_W, 4.95, size=11.5)
    chip(s, "syntax-reviewed")

    # 23 — U3 code
    u3 = elide_blocks(X.first_code(G, "5.8 Worked example U3"), "5.8")
    assert len(u3.split("\n")) <= 18, u3
    s = T.content_slide(prs, "U3: TI domain match (T1071.004)", SHORT, nxt(), TOTAL,
        "SecOps U3 is a domain indicator match, never an IP match. An event variable captures DNS questions; an entity-graph variable captures IOC context of type DOMAIN_NAME; the placeholder domain joins them, grouped by host and domain over one hour. Source type and product name values depend on how your IOC feed is ingested, so inspect a sample entity first and filter on confidence and expiry. Prefer Applied Threat Intelligence where licensed, because Google's curated matching already covers Mandiant indicators retroactively. This rule is for indicators you ingest yourself. Treat every match as a priority lead, not a verdict.",
        f"{G} §5.8", purpose="Entity-joined · event ↔ entity graph on $domain")
    T.code_panel(s, "YARA-L 2.0 · google-secops.md §5.8", u3,
                 T.MARGIN, T.CONTENT_Y + 0.05, 7.6, 4.95, size=12)
    T.bullets(s, [
        ("Domain IOC join ", "(T1071.004) — not an IP match."),
        ("Inspect a sample entity ", "before trusting source_type values."),
        ("Prefer ATI ", "where licensed; this rule is for your own IOCs."),
    ], x=T.MARGIN + 8.0, y=T.CONTENT_Y + 0.2, w=4.1, size=16, gap=8)
    chip(s, "syntax-reviewed")

    # 24 — Divider Part 4
    divider(prs, nxt, 4, "Part 4 — Operations",
            "What you will learn: cases, threat intelligence, UEBA, hunting and where SOAR begins.",
            "Part four is operations: what happens after a detection fires. We will follow detections into cases, look at Google Threat Intelligence and Applied Threat Intelligence, set honest limits for UEBA, and run three starter hunts plus retrohunt triggers. The part closes with a pointer to the SOAR deck, because cases and playbooks deserve their own treatment. The thread throughout: dispositions and closure reasons are data, and they feed tuning.",
            f"{G} §6–§11")

    # 25 — Correlation & cases
    s = T.content_slide(prs, "Correlation: detection → alert → case", SHORT, nxt(), TOTAL,
        "Correlation is the machinery from part three: placeholders join events, match windows group them, outcomes score them. Detections then flow into the SOAR case pipeline, where alerts group into cases by entity and time proximity. Grouping rules are configurable, and both failure directions hurt: too aggressive merges distinct incidents, too loose floods analysts. Each detection carries severity, risk contribution, outcome fields and its contributing events, so triage starts with evidence attached. Record every disposition — true positive, benign true positive, false positive — because dispositions are the raw material for rule precision and the tuning queue.",
        f"{G} §6")
    T.flow(s, ["Detection", "Alert", "Case grouping", "Playbook / analyst", "Close with reason"],
           y=T.CONTENT_Y + 1.0, active=2, alt="Detection to alert to case flow")
    T.bullets(s, [
        ("Dispositions feed precision: ", "TP / benign-TP / FP recorded per alert."),
        ("Prefer widening the match key ", "so one detection covers a burst, over suppression."),
        ("Many detections never alert: ", "contributors feed entity risk instead (§5.3)."),
    ], y=T.CONTENT_Y + 3.1, size=19)

    # 26 — TI + UEBA
    s = T.content_slide(prs, "Threat intelligence and UEBA, honestly", SHORT, nxt(), TOTAL,
        "Google Threat Intelligence combines Mandiant analyst-curated indicators with VirusTotal verdicts and relationship data; entitlement depends on package. Applied Threat Intelligence is Google-managed curated matching against the Mandiant corpus, including retroactive matching when new indicators publish. Your own IOCs run a five-stage lifecycle: ingest, match, alert, retrohunt, retire. UEBA builds per-entity baselines and aggregates risk-score contributions into entity risk. The honest summary: YARA-L supplies what, UEBA supplies weird for them. Do not page on UEBA until two to four weeks of clean identity and endpoint data, and fix context before thresholds.",
        f"{G} §7–§8")
    T.card_grid(s, [
        ("Threat intelligence", "GTI = Mandiant + VirusTotal · ATI retroactive matching · IOC lifecycle: ingest → match → alert → retrohunt → retire. Matches are leads with expiry dates, not verdicts."),
        ("UEBA", "“YARA-L supplies what, UEBA supplies weird for them?” · fix context before thresholds · 2–4 weeks clean data before paging (verify current)."),
    ], cols=2, h=3.4)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 3.75)

    # 27 — Hunting
    _, hrows = X.md_table(G, "9. Threat hunting", 0)
    s = T.content_slide(prs, "Hunting and retrohunt", SHORT, nxt(), TOTAL,
        "Hunting uses UDM search over the same model rules use, plus entity pages for pivoting. Three starter hunts: rare parent-child process pairs, first-seen external destinations per host, and dormant account activity — accounts silent for ninety days that suddenly log on. Retrohunt runs a saved rule version over history with identical semantics; results are detections, not alerts, so nobody gets paged. The table lists five triggers, from new CVEs to parser fixes. Record rule version, range, match count and conclusion in the case: we looked and found nothing is evidence only if recorded.",
        f"{G} §9")
    T.bullets(s, [
        ("Rare parent-child pairs: ", "PROCESS_LAUNCH grouped parent → child, count ascending."),
        ("First-seen destinations: ", "NETWORK_CONNECTION to targets outside your known-good set, per host."),
        ("Dormant accounts: ", "USER_LOGIN after 90 days silent — a classic intrusion tell."),
    ], y=T.CONTENT_Y + 0.1, size=17, gap=6)
    T.table(s, ["Retrohunt trigger", "Retrohunt", "Range"],
            [[clean(r[0]), clean(r[1]), clean(r[2])] for r in hrows],
            col_widths=[1.6, 2.6, 1.8], y=T.CONTENT_Y + 2.05, font=13.5,
            alt="Five retrohunt triggers with ranges")

    # 28 — SOAR pointer
    s = T.content_slide(prs, "SOAR: where detections become work", SHORT, nxt(), TOTAL,
        "SecOps SOAR turns detections into cases: grouping, enrichment playbooks, approval-gated containment such as isolating a host or disabling a user, SLA timers and closure metrics. The one-paragraph version from the guide: automate enrichment fully, automate containment conditionally with human approval for destructive or irreversible steps, give every playbook failure branches, and feed closure reasons back into the rule-tuning queue. Deck 02 gives the full treatment — case lifecycle, playbook patterns, an end-to-end phishing walkthrough, and which playbook each of our fourteen YARA-L rules triggers.",
        f"{G} §11")
    T.flow(s, ["Detection", "Case", "Enrichment playbook", "Approval gate", "Containment", "Closure → tuning"],
           y=T.CONTENT_Y + 1.1, active=3, alt="SOAR flow from detection to closure")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.2, T.CONTENT_W, 1.3,
            "Full treatment: Deck 02 — Google SecOps SOAR: case lifecycle, playbook patterns, phishing walkthrough, rule-to-playbook mapping for all 14 YARA-L rules.",
            size=19, color=T.MUTED, line_spacing=1.2)

    # 29 — Divider Part 5
    divider(prs, nxt, 5, "Part 5 — Night Shift",
            "What you will learn: one incident, four detections, nine minutes to containment.",
            "Part five replays Night Shift, the incident shared across all four platform guides with identical canonical facts. At 02:10 an external address brute-forces the svc-backup service account on SRV-BACKUP01. Fourteen failures land by 02:13, when a logon succeeds. U1 fires at 02:14, LSASS access follows at 02:16, shadow copies are deleted at 02:17, and a TI-listed domain resolves at 02:19. Watch how each detection adds evidence to one case.",
            f"{G} §12")

    # 30 — Timeline
    s = T.content_slide(prs, "Night Shift timeline", SHORT, nxt(), TOTAL,
        "At 02:14 the U1 detection opens a case: fourteen failed logons for svc-backup from 203.0.113.9, then a success at 02:13, with outcome fields attached. Enrichment adds that SRV-BACKUP01 is the backup server at 10.0.5.23, criticality high, and that svc-backup normally logs on only from the backup VLAN. At 02:16 an unsigned binary opens LSASS, risk ninety-five, grouped into the same case. At 02:17 U2 fires on vssadmin delete shadows. At 02:19 U3 confirms the host resolved a TI-listed domain, resolving to 203.0.113.66, before isolation completed.",
        f"{G} §12")
    T.timeline(s, [
        ("02:10", "Brute force begins: 203.0.113.9 → svc-backup"),
        ("02:13", "14th failure, then a successful logon"),
        ("02:14", "U1 case opens (risk 80)"),
        ("02:16", "LSASS PROCESS_OPEN, unsigned binary (risk 95)"),
        ("02:17", "U2: vssadmin delete shadows"),
        ("02:19", "U3: TI domain → 203.0.113.66"),
    ], y=T.CONTENT_Y + 1.7, alt="Night Shift timeline in Google SecOps")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.2, T.CONTENT_W, 0.9,
            "Host SRV-BACKUP01 (10.0.5.23) · attacker 203.0.113.9 · 14 failures 02:10–02:13 · success 02:13.",
            size=17, color=T.MUTED)

    # 31 — Pivots, containment, closure
    s = T.content_slide(prs, "Night Shift: pivots, containment, closure", SHORT, nxt(), TOTAL,
        "Pivots run user to host to process: svc-backup's entity page shows ninety days of backup-VLAN logons until tonight, and retrohunt scopes the source IP across thirty days and the U3 domain across ninety, finding no other host. Containment is approval-gated: the analyst approves EDR isolation of the server, svc-backup is disabled and its password rotated, and the IP and domain are blocked through a reference-list update with expiry. The host is rebuilt from a gold image, because LSASS access means assume credential theft for that account. MTTD was four minutes, MTTC nine. The lesson becomes a new contributor rule: service-account logon from a non-service VLAN.",
        f"{G} §12")
    T.metric_cards(s, [
        ("4 min", "MTTD", "first malicious event → alert"),
        ("9 min", "MTTC", "alert → containment"),
        ("1 host", "Blast radius", "no other host resolved the U3 domain in 90 days"),
    ], y=T.CONTENT_Y + 0.3, h=1.9)
    T.bullets(s, [
        ("Contain: ", "approval-gated isolation · svc-backup disabled · block IP + domain with expiry · rebuild from gold image."),
        ("Close: ", "root cause “internet-exposed RDP, weak service-account password” feeds tuning."),
        ("Lesson: ", "new contributor rule — service-account logon from non-service VLAN."),
    ], y=T.CONTENT_Y + 2.6, size=18)

    # 32 — Roadmap + pitfalls
    s = T.content_slide(prs, "Roadmap: eight weeks, and the top pitfalls", SHORT, nxt(), TOTAL,
        "The roadmap runs eight weeks. Phase 0, week zero, settles decisions that are expensive to change: label vocabulary, namespace plan, data-RBAC scopes and retention sign-off. Phase 1, weeks one to two, lands identity and EDR with curated detections alerting off. Phase 2, weeks three to four, adds parser extensions and detection waves. Phase 3, weeks five to six, hardens to at least ninety-five percent field completeness on rule-critical fields. Phase 4, weeks seven to eight, purple-teams the rules and goes live. The top pitfalls are parser debt, label sprawl, the curated-rule flood, and alerts-only connectors.",
        f"{G} §13–§14")
    T.chevrons(s, ["Phase 0 · Wk 0\nDecisions", "Phase 1 · Wk 1–2\nIdentity + EDR", "Phase 2 · Wk 3–4\nParsers + waves", "Phase 3 · Wk 5–6\nHardening ≥95%", "Phase 4 · Wk 7–8\nPurple-team + go-live"],
               y=T.CONTENT_Y + 0.35, active=4, alt="SecOps implementation phases 0 to 4")
    T.table(s, ["Pitfall", "Fix"],
            [["Parser debt", "Extension-first, parser register, regression samples"],
             ["Label sprawl", "Controlled vocabulary enforced in collector templates"],
             ["Curated-rule flood", "Alerting off first; review, exclude, then alert per category"],
             ["Alerts-only connectors", "Positive-test every connector: telemetry, not just alerts"]],
            col_widths=[1.6, 3.2], y=T.CONTENT_Y + 2.0, font=14,
            alt="Top four SecOps implementation pitfalls")

    # 33 — Things that change + migration
    _, trows = X.md_table(G, "Things that change", 0)
    show = [trows[i] for i in (0, 1, 2, 3, 4, 6)]
    s = T.content_slide(prs, "Things that change, and migration", SHORT, nxt(), TOTAL,
        "Six entries from the accuracy register matter most. Naming: Chronicle became Google SecOps in 2024, but roles/chronicle persists. TI branding and packages drift with packaging. Retention near twelve months is historical and contract-dependent. The Bindplane-based forwarder is recommended while the legacy forwarder still exists. YARA-L features — data tables, composite rules, metrics functions, the roughly forty-eight-hour window cap — move quarterly. For migration, translate by intent, not syntax: write behaviour, entities, window, threshold and exclusions in neutral form, then dual-run the top twenty detections for two to four weeks and investigate every divergence.",
        f"{G} §15 + Things that change")
    T.table(s, ["Topic", "Current understanding", "Why it drifts"],
            [[clean(r[0]), clean(r[1]), clean(r[2])] for r in show],
            col_widths=[1.2, 2.8, 1.8], font=13.5,
            alt="Six SecOps accuracy-register entries")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.7,
            "Migration: translate by intent · dual-run top 20 detections 2–4 weeks · investigate every divergence.",
            size=17, color=T.MUTED)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 0.12)

    # 34 — Interview + closing
    s = T.content_slide(prs, "Interview angles and closing", SHORT, nxt(), TOTAL,
        "Practise these three aloud. What is Google SecOps in one sentence? Google's cloud SIEM plus SOAR: it normalizes telemetry into UDM, detects with YARA-L, and keeps enough history to hunt backwards. A detection stopped firing after a firewall upgrade? Check pipeline health before rule logic: source volume, parser failure rate, field completeness. How do you test a YARA-L rule? Editor test run, retrohunt thirty to ninety days for precision, a benign-trigger positive test, then live with alerting off. Then go deeper: the YARA-L pack holds fourteen detections, and deck 02 covers SOAR.",
        f"{G} §1, §3.6, §5.5 + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Q: SecOps in one sentence?", "Cloud SIEM+SOAR: normalize into UDM, detect with YARA-L, keep history to hunt backwards."),
        ("Q: Detection stopped after an upgrade?", "Pipeline health first: volume, parser failures, field completeness — format drift breaks detections silently."),
        ("Q: How do you test a YARA-L rule?", "Editor test → retrohunt 30–90 days → benign trigger → live with alerting off → promote."),
    ], cols=3, y=T.CONTENT_Y + 0.1, h=2.0)
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/siem-platforms/google-secops.md. Licence: MIT."),
        ("Go deeper", "rules/google-secops.md (14 YARA-L detections). Next: Deck 02 Google SecOps SOAR."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md."),
        ("Interview angle", "“How do you test a YARA-L rule?” — practise the §5.5 answer aloud."),
    ], cols=4, y=T.CONTENT_Y + 2.45, h=2.1)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.8, T.CONTENT_W, 0.5,
            "Sister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=15, color=T.MUTED)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
