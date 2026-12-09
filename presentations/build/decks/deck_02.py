"""Deck 02 — Google SecOps SOAR: Where Detections Become Work.

Outline: presentations/DESIGN.md §2 (Deck 02, own outline, 24 slides
+ 6 concept-explainer slides after "Closure is data" = 30).
Tables are pulled from the SOAR guide at build time (extract.py);
speaker notes end with the source file + section.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import theme as T
import extract as X

SHORT = "02 · Google SecOps SOAR"
TOTAL = 30
SOAR = "guides/siem-platforms/google-secops-soar.md"
SECOPS = "guides/siem-platforms/google-secops.md"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def two_col(slide, left_head, left_items, right_head, right_items, y=T.CONTENT_Y + 0.2, h=4.4):
    """Two side-by-side panels: accent-headed left, slate right."""
    gap = 0.35
    w = (T.CONTENT_W - gap) / 2
    for i, (head, items) in enumerate([(left_head, left_items), (right_head, right_items)]):
        x = T.MARGIN + i * (w + gap)
        T._box(slide, x, y, w, h, fill=T.SURFACE, line=T.ACCENT if i == 0 else T.BORDER,
               line_w=1.75 if i == 0 else 1.0, radius=0.05)
        T._text(slide, x + 0.3, y + 0.22, w - 0.6, 0.5, head, size=19, color=T.ACCENT if i == 0 else T.TEXT, bold=True)
        paras = []
        for it in items:
            if isinstance(it, tuple):
                paras.append([("▸ ", {"color": T.ACCENT, "bold": True}), (it[0], {"bold": True}), (it[1], {})])
            else:
                paras.append([("▸ ", {"color": T.ACCENT, "bold": True}), (it, {})])
        T._text(slide, x + 0.3, y + 0.85, w - 0.6, h - 1.0, paras, size=17.5, space_after=9, line_spacing=1.12)


def flow2(slide, steps, y=T.CONTENT_Y + 0.35, alt="Flow diagram"):
    """Numbered flow in two rows of four boxes (reading order = numbers)."""
    cols = 4
    gap = 0.3
    w = (T.CONTENT_W - gap * (cols - 1)) / cols
    h = 1.55
    for i, s in enumerate(steps):
        r, c = divmod(i, cols)
        x = T.MARGIN + c * (w + gap)
        yy = y + r * (h + 0.55)
        T._box(slide, x, yy, w, h, radius=0.1)
        T._text(slide, x + 0.15, yy + 0.12, w - 0.3, 0.35, f"{i + 1}", size=15, color=T.ACCENT, bold=True)
        T._text(slide, x + 0.15, yy + 0.48, w - 0.3, h - 0.55, s, size=16.5, bold=True,
                align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE, line_spacing=1.08)
        if c < cols - 1 and i < len(steps) - 1:
            ar = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x + w + 0.03), Inches(yy + h / 2 - 0.11),
                                        Inches(gap - 0.06), Inches(0.22))
            ar.fill.solid(); ar.fill.fore_color.rgb = T.BORDER; ar.line.fill.background(); ar.shadow.inherit = False
    # down arrow between rows, under the last box of row 1
    if len(steps) > cols:
        x = T.MARGIN + (cols - 1) * (w + gap) + w / 2 - 0.11
        ar = slide.shapes.add_shape(MSO_SHAPE.DOWN_ARROW, Inches(x), Inches(y + h + 0.08),
                                    Inches(0.22), Inches(0.4))
        ar.fill.solid(); ar.fill.fore_color.rgb = T.BORDER; ar.line.fill.background(); ar.shadow.inherit = False
    T.set_alt(slide.shapes[-1], alt + ": " + " → ".join(steps))


def mini_table(slide, headers, rows, y, h, col_widths=None, font=14.5, header_font=15, alt="Table"):
    """Compact table with explicit height (for stacking two tables)."""
    nrows, ncols = len(rows) + 1, len(headers)
    gf = slide.shapes.add_table(nrows, ncols, Inches(T.MARGIN), Inches(y), Inches(T.CONTENT_W), Inches(h))
    tbl = gf.table
    tbl.first_row = False; tbl.horz_banding = False
    if col_widths:
        s = sum(col_widths)
        for i, cw in enumerate(col_widths):
            tbl.columns[i].width = Inches(T.CONTENT_W * cw / s)
    tbl.rows[0].height = Inches(0.42)
    bh = (h - 0.42) / max(len(rows), 1)
    for r in range(1, nrows):
        tbl.rows[r].height = Inches(bh)

    def style(cell, text, bold, fill, size):
        cell.fill.solid(); cell.fill.fore_color.rgb = fill
        cell.margin_left = Inches(0.12); cell.margin_right = Inches(0.08)
        cell.margin_top = Inches(0.03); cell.margin_bottom = Inches(0.03)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame; tf.word_wrap = True
        tf.clear()
        p = tf.paragraphs[0]; p.line_spacing = 1.05
        r = p.add_run(); r.text = str(text)
        r.font.name = T.FONT; r.font.size = Pt(size); r.font.bold = bold; r.font.color.rgb = T.TEXT

    for i, htxt in enumerate(headers):
        style(tbl.cell(0, i), htxt, True, T.SURFACE_ALT, header_font)
    for r, row in enumerate(rows):
        fill = T.SURFACE if r % 2 == 0 else T.BG
        for c, val in enumerate(row):
            style(tbl.cell(r + 1, c), val, c == 0, fill, font)
    T.set_alt(gf, alt)
    return gf


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "02", "Google SecOps SOAR: Where Detections Become Work",
                  "Cases, playbooks and approval gates — cutting a 45–90 minute phishing case to about 22 minutes",
                  "Welcome to the SOAR companion deck. The SecOps deck covered ingestion, UDM and YARA-L detection; this one covers what happens after a detection fires: cases, enrichment, playbooks, approvals and closure. It is written for SOC leads, tier-two and tier-three analysts, and SOAR engineers. By the end you will be able to design cases, playbooks and approval gates that cut a forty-five to ninety minute phishing case to about twenty-two minutes, without automating a disaster. Everything here comes from one guide, named in every slide's notes.",
                  f"{SOAR} (intro)")
    n = 1

    # 2 — Why SOAR exists
    s = T.content_slide(prs, "Why SOAR exists", SHORT, nxt(), TOTAL,
        "SOAR — Security Orchestration, Automation and Response — is where detections become work. A SIEM that detects perfectly but hands analysts a raw alert queue still fails: analysts drown in lookups, containment waits for someone to wake up, and the same phishing email gets investigated forty times. SecOps puts case management and playbook automation in the same console as detection, sharing the same entities and event history, so enrichment fetched once is visible everywhere the entity appears.",
        f"{SOAR} (intro)")
    T.bullets(s, [
        ("Analysts drown in lookups: ", "the same verdicts fetched by hand, case after case."),
        ("Containment waits: ", "action stalls until someone wakes up and clicks."),
        ("The same phish, forty times: ", "identical investigations repeated instead of automated once."),
    ], y=T.CONTENT_Y + 0.3)
    T.quote(s, "A SIEM that detects perfectly but hands analysts a raw alert queue still fails.",
            T.MARGIN, T.CONTENT_Y + 3.3, T.CONTENT_W, size=23)

    # 3 — Detection → alert → case
    s = T.content_slide(prs, "Detection → alert → case", SHORT, nxt(), TOTAL,
        "Three objects carry the whole flow. A detection is a YARA-L rule match carrying the matched UDM events plus outcome variables such as risk score and affected user. An alert is a detection promoted for action — and many detections never alert, because contributor rules in a risk-based design feed entity risk instead. Alerts group into a case, the unit of analyst work, which owns the investigation, the playbook runs and the closure decision. Closure with a reason feeds metrics and rule tuning.",
        f"{SOAR} §1")
    T.flow(s, ["Detection\n+ outcome vars", "Alert", "Grouping", "Case", "Playbook /\nanalyst", "Close\nwith reason", "Metrics +\ntuning"],
           y=T.CONTENT_Y + 1.0, alt="Detection to case flow")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.2, T.CONTENT_W, 1.4,
            "Many detections never alert: contributor rules feed entity risk instead. The shared entity model means the user in a detection's outcome is the same object the case displays and the playbook enriches.",
            size=18.5)

    # 4 — Grouping is detection logic
    s = T.content_slide(prs, "Grouping is detection logic", SHORT, nxt(), TOTAL,
        "Grouping decides which alerts share a case: SecOps groups by similarity — shared entities such as the same user, host or observable, the same rule, and a time window — using grouping logic you configure. Good grouping turns forty-seven failed-logon alerts into one case about one account. Over-grouping collapses distinct incidents behind shared entities like NAT IPs; under-grouping fragments one incident across analysts. Analysts can merge cases manually, but treat grouping rules as detection logic, not cosmetics, and verify the current controls in your tenant.",
        f"{SOAR} §1–§2")
    two_col(s, "Grouping inputs",
            ["Shared entities: same user, host or observable", "Same rule and a time window", "Grouping logic you configure †", "Manual merge when two cases prove to be one incident"],
            "Failure modes",
            [("Over-grouping: ", "NAT IPs and service accounts collapse distinct incidents into one case."),
             ("Under-grouping: ", "one incident fragments across analysts and duplicate cases."),
             ("Fix: ", "exclude shared entities from grouping keys; track merge/split rates.")])
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.75)

    # 5 — Case lifecycle
    s = T.content_slide(prs, "The case lifecycle", SHORT, nxt(), TOTAL,
        "A case moves through five stages, and designing each stage deliberately — rather than accepting defaults — is most of SOAR implementation work. Cases are ingested from SIEM alerts, connectors and manual creation. Alerts group and merge. Triage lands cases in queues by priority, type or environment, and SLA clocks start here. Investigation works the case surfaces. Response runs through playbooks or manual actions, and closure requires a reason and a root cause. Roles mirror the stages: tier one triages, tier two investigates and approves, tier three owns playbooks.",
        f"{SOAR} §2")
    T.chevrons(s, ["Ingest", "Group & merge", "Triage", "Investigate", "Respond & close"],
               y=T.CONTENT_Y + 0.7, active=3, alt="The five-stage case lifecycle")
    T.bullets(s, [
        ("Ingest: ", "SIEM alerts, connectors (e.g. a phishing mailbox), manual/API creation."),
        ("Triage: ", "queues by priority, type or environment; priority combines severity with entity context."),
        ("Close: ", "a closure reason and a root cause are required — a case closed without a reason teaches the system nothing."),
    ], y=T.CONTENT_Y + 2.4, size=18.5)

    # 6 — Four investigation surfaces
    s = T.content_slide(prs, "Four investigation surfaces", SHORT, nxt(), TOTAL,
        "The case view gives four working surfaces — verify the current names in your tenant. The entity explorer shows every entity with its enrichment, risk and cross-case history. The timeline puts SIEM events, playbook steps and analyst actions in one time-ordered record. Insights surface platform observations such as related alerts. The wall holds notes and evidence, your audit trail: if it isn't on the wall, it didn't happen. From the case, analysts pivot into UDM search without re-typing identifiers.",
        f"{SOAR} §2")
    T.card_grid(s, [
        ("Entity explorer", "Every entity with enrichment, risk and cross-case history — a hash verdict learned in one case appears in the next."),
        ("Timeline", "SIEM events, playbook steps and analyst actions in one time-ordered record."),
        ("Insights", "Platform observations such as related alerts, surfaced on the case."),
        ("Wall", "Notes and evidence — the audit trail. If it isn't on the wall, it didn't happen."),
    ], cols=4, h=3.2)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 3.7)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W - 2.4, 0.6,
            "Surface names: verify current. From the case, pivot into UDM search without re-typing identifiers.",
            size=16, color=T.MUTED)

    # 7 — Closure is data
    s = T.content_slide(prs, "Closure is data", SHORT, nxt(), TOTAL,
        "Closure requires a closure reason and a root cause: true positive, benign true positive — real but authorised — false positive, or duplicate. That data feeds the metrics in section ten and the tuning loop in section nine: high false-positive rules go to detection engineering with case links attached, and benign-true-positive clusters become reference-list exclusions with owners and expiry. Environments partition cases, playbooks and integrations for business units, regions or MSSP customers — decide the model early, because moving playbooks between environments later is migration work.",
        f"{SOAR} §2")
    T.bullets(s, [
        ("Four closure reasons: ", "true positive · benign true positive · false positive · duplicate — plus a root cause."),
        ("Closure feeds tuning: ", "high-FP rules go to detection engineering; benign-TP clusters become owned, expiring exclusions."),
        ("Environments partition tenants: ", "cases, playbooks and integrations split by business unit, region or MSSP customer — decide early."),
        ("Roles mirror the org chart: ", "tier 1 triages, tier 2 approves containment, tier 3 owns playbooks and grouping."),
    ], size=19)

    # 8–13 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: detection, alert, case", SHORT, nxt(), TOTAL,
        "Fix three words before the playbook machinery. A detection is a YARA-L rule match: it carries the matched UDM events plus outcome variables such as risk score and affected user. An alert is a detection promoted for action — and not every detection alerts, because contributor rules feed entity risk instead of paging. A case is the unit of analyst work: one or more alerts grouped by shared entity and time window, owning the investigation, the playbook runs and the closure decision. Night Shift shows grouping at work: U1 at 02:14, LSASS access at 02:16, U2 at 02:17 and U3 at 02:19 share one host — U1 and U2 also share the account, while U3 keys on host and domain — so they land in one case — one story, one analyst, one closure. Why it matters: analysts work cases, not detections, so grouping quality decides whether an incident reads as one story or fragments across queues.",
        f"{SOAR} §1 + {SECOPS} §12", purpose="three objects, plain words")
    T.card_grid(s, [
        ("Detection", "A YARA-L rule matched events. Carries the matched UDM events + outcome variables: risk score, affected user, failure count."),
        ("Alert", "A detection someone must act on. Some detections never alert — weak signals just add points to a user's or host's risk score."),
        ("Case", "The unit of analyst work. Alerts grouped by shared entity + time window; owns investigation, playbook runs, notes and closure."),
    ], cols=3, y=T.CONTENT_Y + 0.15, h=2.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 2.95, T.CONTENT_W, 1.2,
            "Night Shift, grouped: U1 02:14 · LSASS 02:16 · U2 02:17 · U3 02:19 — all four share host SRV-BACKUP01 (U1 and U2 also share svc-backup) → ONE case, not four queues.",
            size=18, line_spacing=1.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 0.7,
            "Why it matters: analysts work cases, not detections — grouping turns 47 failed-logon alerts into one case about one account (§1).",
            size=17.5, color=T.MUTED, line_spacing=1.2)

    s = T.content_slide(prs, "The case lifecycle, worked", SHORT, nxt(), TOTAL,
        "Walk one phishing case through the lifecycle; times are illustrative for a tuned deployment, the sequence is the point. At 0:02 the mailbox connector creates the case — that is the alert becoming work. Triage routes it to the phishing queue and starts the SLA clock. Enrichment runs in parallel — VirusTotal and Google Threat Intelligence verdicts, Mandiant context, authentication headers — and by 0:05 the evidence scores 85: malicious. Scoping finds 34 recipients and 2 clicks by 0:09. At 0:14 comes the one manual step: the analyst reviews the evidence view and approves purge and block. Containment completes at 0:17, identity actions for the clickers at 0:20, and the case closes at 0:22 as a true positive. The disposition is data: true positive, benign true positive, false positive and duplicate closures feed rule precision — true positives divided by true plus false positives — and high-false-positive rules go back to detection engineering with case links attached.",
        f"{SOAR} §2 + §8 + §9; {SECOPS} §10", purpose="one phishing case, alert to close")
    T.timeline(s, [
        ("0:02", "Alert → case\n(phishing queue)"),
        ("0:05", "Triage + enrich\nverdict 85"),
        ("0:09", "Scope: 34 recipients\n2 clicked"),
        ("0:14", "Analyst approves\npurge + block"),
        ("0:17", "Contain: purged\n+ blocked"),
        ("0:22", "Close: true positive\nmetrics recorded"),
    ], y=T.CONTENT_Y + 1.55, alt="Phishing case lifecycle timeline")
    T.bullets(s, [
        ("Stages in plain words: ", "triage routes and prioritises · enrich adds verdicts and context · verdict scores the evidence · contain acts · close records the disposition."),
        ("Dispositions feed precision: ", "TP / benign TP / FP / duplicate → rule precision = TP ÷ (TP+FP), benign TP and duplicates excluded — write that into the definition; high-FP rules return to detection engineering with case links."),
    ], y=T.CONTENT_Y + 3.4, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.95, T.CONTENT_W, 0.5,
            "Why it matters: a case closed without a reason teaches the system nothing (§2).",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "Playbook anatomy", SHORT, nxt(), TOTAL,
        "Every playbook in this deck has the same five-part anatomy; phishing shows each part. The trigger decides when it runs: a user-reported email arriving through the mailbox connector, or an email-gateway alert — destructive playbooks trigger narrowly. Enrichment is read-only gathering: VirusTotal and Google Threat Intelligence verdicts on every URL and hash, Mandiant context, SPF, DKIM and DMARC results, and sandbox detonation for suspicious items where licensed. The verdict scores that evidence against thresholds — sixty or more is malicious. Containment scopes first — every recipient, every click — then, behind an approval gate, purges the message estate-wide, blocks sender and URL, and hands clickers to the identity pattern. Close records the verdict, purge count and click count, notifies the reporter, and feeds the metrics. Why it matters: the same five steps in the same order at 09:12 and at 03:00 — completeness and consistency, not just speed.",
        f"{SOAR} §3 + §7.1 + §8", purpose="trigger → enrich → verdict → contain → close")
    T.flow(s, ["Trigger", "Enrich", "Verdict", "Contain", "Close"],
           y=T.CONTENT_Y + 0.25, alt="Playbook anatomy: trigger, enrich, verdict, contain, close")
    T.bullets(s, [
        ("Trigger — ", "reported email via mailbox connector, or gateway alert. Destructive playbooks trigger narrowly."),
        ("Enrich — ", "VT/GTI verdicts, Mandiant context, SPF/DKIM/DMARC; suspicious items detonate in a sandbox where licensed (verify current)."),
        ("Verdict — ", "score the evidence: ≥60 malicious · 25–59 suspicious · <25 benign (§8 table, next slide)."),
        ("Contain — ", "scope recipients + clicks → approval gate → purge estate-wide, block sender/URL; clickers → identity pattern."),
        ("Close — ", "verdict, purge count, click count on the wall; reporter notified; metrics feed tuning."),
    ], y=T.CONTENT_Y + 2.05, size=17.5, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.5,
            "Why it matters: the same five steps at 09:12 and 03:00 — completeness and consistency, not just speed (§8).",
            size=17.5, color=T.MUTED)

    _, cscore = X.md_table(SOAR, "8. Worked walkthrough", 0)
    _, cthresh = X.md_table(SOAR, "8. Worked walkthrough", 1)
    s = T.content_slide(prs, "Verdicts need evidence: the decision table", SHORT, nxt(), TOTAL,
        "A verdict is arithmetic on evidence, not a vibe. Each signal adds or subtracts points: a malicious attachment hash plus fifty, a malicious URL or domain plus forty, a credential-harvest detonation plus forty, a DMARC failure with a lookalike sender plus twenty-five, a sender domain under thirty days old plus fifteen. Clean evidence subtracts: aligned authentication from a known sender minus thirty, a known-good signed attachment minus twenty. Worked example: malicious hash fifty, lookalike DMARC failure twenty-five, new domain fifteen — ninety, over the sixty threshold, so malicious and onto the approval-gated containment path. The walkthrough case scored eighty-five; section 8 does not show that breakdown, so do not invent one. Click evidence changes the action rather than the score: two users clicked, so after purge the identity pattern revokes sessions and forces resets. Why it matters: without evidence thresholds, automation either over-blocks legitimate mail estate-wide or under-reacts to a real phish.",
        f"{SOAR} §8 + §7.1", purpose="evidence → score → verdict → action")
    mini_table(s, ["Evidence signal", "Points"], [[clean(r[0]), clean(r[1])] for r in cscore],
               y=T.CONTENT_Y + 0.05, h=2.7, col_widths=[4.2, 0.8], font=13.5, alt="Phishing verdict evidence signals and points")
    mini_table(s, ["Total score", "Verdict", "Action"], [[clean(c) for c in r] for r in cthresh],
               y=T.CONTENT_Y + 2.9, h=1.3, col_widths=[1.2, 1.4, 3.2], font=13.5, alt="Verdict thresholds and actions")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 1.0,
            "Worked: hash +50 · lookalike DMARC fail +25 · domain <30 days +15 = 90 → malicious. Clicks change the action, not the score: 2 clicks → identity pattern (revoke + reset). Starting weights (§8) — tune to your gateway.\nWhy it matters: without thresholds, automation over-blocks legit mail or under-reacts to real phish.",
            size=16.5, line_spacing=1.2)

    s = T.content_slide(prs, "Human-in-the-loop approvals", SHORT, nxt(), TOTAL,
        "Automation decides how fast; humans decide whether. The playbook proposes, the analyst disposes — for anything destructive. Read-only work runs alone: enrichment lookups and scoping searches need no permission. Reversible, high-confidence, low-risk containment can run alone too: auto-isolating a workstation on U2, shadow-copy deletion, the ransomware precursor. A threat-intelligence domain match does not run alone — TI matches are leads with expiry dates, confirmed first, with containment on follow-on activity. But isolating SRV-BACKUP01, the backup server, waits for a human: a wrong workstation isolation costs one user's afternoon, a wrong server isolation costs a business service. The same gate guards estate-wide purge, privileged-account resets, and irreversible deletion always. Every gate needs a timeout with a safe default written into the playbook: a workstation actively encrypting proceeds and escalates; an email purge holds and re-notifies; a timeout must never silently mean approve for irreversible actions. And measure approval latency — it is usually the largest part of containment time, and it is a staffing number, not a technology one.",
        f"{SOAR} §5 + §7.2 + §10", purpose="automation proposes, humans approve the destructive steps")
    two_col(s, "Runs alone (automation acts)",
            [("Enrichment: ", "VT/GTI + Mandiant lookups, auth checks, scoping searches — read-only, always."),
             ("Auto-isolate a workstation on U2: ", "shadow-copy deletion — high confidence, low-risk class, reversible (§5, §9)."),
             ("Auto-close known-benign: ", "verdict + evidence on the wall, QA-sampled (§7.4).")],
            "Waits for a human (approval gate)",
            [("Isolate SRV-BACKUP01: ", "a server — wrong isolation costs a business service (§7.2)."),
             ("Estate-wide purge: ", "purging legitimate mail is the classic SOAR own-goal (§7.1)."),
             ("Revoke + reset privileged accounts; ", "irreversible deletion — never without approval (§5).")],
            h=3.55)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.95, T.CONTENT_W, 1.2,
            "Timeout = safe default, written per gate: workstation encrypting → proceed + escalate · email purge → hold + re-notify · never let timeout silently mean “approve”.\nWhy it matters: approval latency is usually the largest part of containment time — a staffing number, not a technology one (§10).",
            size=17, line_spacing=1.2)

    s = T.content_slide(prs, "SLA timers, with numbers", SHORT, nxt(), TOTAL,
        "Two clocks measure response. MTTA is acknowledged minus alert created; MTTC is containment minus alert created, for confirmed incidents. Work the Night Shift numbers: the U1 alert creates the case at 02:14, an analyst acknowledges at 02:19 — five minutes of MTTA, an illustrative ack time the walkthrough does not record. Containment lands at 02:23 — nine minutes of MTTC, the figure the SecOps walkthrough records. SLA definitions attach timers by priority: the guide's example is critical acknowledged in fifteen minutes and contained in one hour, medium acknowledged in four hours — example timers, not a recommendation. Pause conditions are explicit states — waiting on a user, a vendor, business approval — never analyst discretion, or reporting becomes fiction. Escalation is automated: notify the queue lead at seventy-five percent, page the duty manager at breach, raise priority. Why it matters: if approval latency breaches the containment SLA, fix staffing or gating — not the SLA.",
        f"{SOAR} §6; {SECOPS} §10 + §12", purpose="MTTA and MTTC, worked on Night Shift")
    T.metric_cards(s, [
        ("5 min", "MTTA: alert → ack", "02:14 → 02:19 (illustrative — not in §12)"),
        ("9 min", "MTTC: alert → contained", "02:23 · Night Shift §12"),
        ("75%", "notify queue lead", "page duty manager at 100%"),
        ("15m / 1h", "critical ack / contain", "Night Shift used 33% / 15% of these"),
    ], y=T.CONTENT_Y + 0.3, h=2.35)
    T.bullets(s, [
        ("Definitions: ", "MTTA = acknowledged − alert created · MTTC = containment − alert created (confirmed incidents). SOAR metrics (slide 28) call the containment leg MTTR by playbook."),
        ("Pause states are explicit: ", "the SLA clock may only stop in named states (waiting on user, vendor or approval). If analysts can pause it at will, the SLA numbers mean nothing."),
        ("Breach path: ", "queue lead at 75%, page duty manager at breach. Set timers from measured baselines."),
    ], y=T.CONTENT_Y + 2.8, size=17, gap=5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 5.0, T.CONTENT_W, 0.4,
            "Why it matters: fix staffing or gating when approval latency breaches the SLA — not the SLA (§6).",
            size=16.5, color=T.MUTED)

    # 14 — Playbook building blocks
    s = T.content_slide(prs, "Playbook building blocks", SHORT, nxt(), TOTAL,
        "A playbook is a workflow attached to cases: when a case matches the trigger conditions, the workflow runs. Triggers decide when it runs — a destructive playbook triggers narrowly. Actions are the steps: call an integration, run a SIEM search, notify, create a ticket. Conditions branch the workflow, and every condition needs an explicit else path. Blocks are reusable sub-playbooks, so a bug is fixed once, not thirty times. Views shape the analyst's decision surface, placeholders bind data between steps, and the simulator exercises playbooks against historical cases before they run live.",
        f"{SOAR} §3")
    T.card_grid(s, [
        ("Triggers", "Case/alert created, state change, or manual start. Destructive playbooks trigger narrowly."),
        ("Actions", "Call an integration, run a SIEM search, set a field, notify, create a ticket."),
        ("Conditions & flow", "If/else, loops, parallel branches, waits — every condition needs an explicit else."),
        ("Blocks", "Reusable sub-playbooks (“enrich IP observable”). Fix a bug once, not thirty times."),
        ("Views & widgets", "Verdict tables, entity cards, action buttons — not raw JSON. †"),
        ("Placeholders", "Bind data between steps. Most playbook bugs live here — check for empty values. †"),
        ("Simulator", "Exercise against sample or historical cases before live triggers. †"),
    ], cols=4)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, 1.02)

    # 15 — A playbook is production code
    s = T.content_slide(prs, "Production code with a blast radius", SHORT, nxt(), TOTAL,
        "One design rule covers most of this section: a playbook is production code that can isolate hosts and disable accounts. It gets the same review, testing and change control as a detection rule — more, because its blast radius is larger. A wrong detection rule creates noise; a wrong containment rule can isolate a fleet before anyone notices. Test safely: simulate against historical cases, inspect every action's inputs and outputs, enable first on a narrow trigger with enrichment-only steps, and never debut a containment action on a live, unscoped trigger.",
        f"{SOAR} §3")
    T.quote(s, "A playbook is production code that can isolate hosts and disable accounts.",
            T.MARGIN, T.CONTENT_Y + 0.35, T.CONTENT_W, size=25)
    T.bullets(s, [
        ("Same discipline as a rule — more: ", "review, testing and change control, because the blast radius is larger."),
        ("Test in simulation first: ", "historical cases, inspect inputs and outputs, then a narrow live trigger."),
        ("Automation amplifies mistakes at machine speed: ", "a wrong containment rule can isolate a fleet before anyone notices."),
    ], y=T.CONTENT_Y + 2.1, size=19)

    # 16 — Integrations starter catalog
    headers, rows = X.md_table(SOAR, "4. Integrations and actions catalog", 0)
    cats = {}
    for r in rows:
        cats.setdefault(clean(r[0]), []).append((clean(r[1]), clean(r[2]), clean(r[3])))
    order = ["Threat intelligence", "EDR", "Identity", "Email", "Ticketing", "Comms"]
    cat_rows = []
    for cat in order:
        items = cats.get(cat, [])
        names = " · ".join(i[0] for i in items)
        actions = "; ".join(i[1] for i in items)
        use = items[0][2] if items else ""
        cat_rows.append([cat, names, actions, use])
    s = T.content_slide(prs, "Integrations starter catalog", SHORT, nxt(), TOTAL,
        "Playbooks act through integrations: packaged connectors installed from the marketplace, each exposing actions, connectors and sometimes jobs. This is the starter catalog most SOCs build first, condensed to six categories: threat intelligence for verdicts, EDR for containment, identity for account actions, email for search-and-purge, ticketing for the ITSM record, and comms for notifications and approval gates. Action names are paraphrased in the guide — check your installed integration version for exact names, and prefer marketplace integrations, because vendor-maintained actions survive API changes better than your fork.",
        f"{SOAR} §4")
    T.table(s, ["Category", "Integrations", "Key actions (paraphrased †)", "Typical use"], cat_rows,
            col_widths=[1.15, 1.9, 2.6, 1.9], font=13.5, header_font=14.5,
            alt="Starter integration catalog by category")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, 1.02)

    # 17 — Connectors vs actions vs jobs
    s = T.content_slide(prs, "Connectors vs actions vs jobs", SHORT, nxt(), TOTAL,
        "Confusing connectors with actions is a common design error. If data must arrive continuously, it is a connector: a scheduled pull that creates alerts and cases from an external source, like the phishing mailbox. If a playbook needs it on demand, it is an action, called by a playbook step. A job runs on a schedule for housekeeping — syncing a watchlist, expiring stale data. Remote agents execute actions inside your network; if an agent is down, playbooks must fail loudly, not close cases as if containment happened. And calendar credential expiry: expired credentials are the most common cause of silent playbook failure.",
        f"{SOAR} §4")
    T.card_grid(s, [
        ("Connector — arrives continuously", "Scheduled pull that creates alerts/cases from an external source. Canonical example: the phishing mailbox connector."),
        ("Action — on demand", "Runs inside a playbook when a step calls it: isolate host, purge message, revoke sessions."),
        ("Job — housekeeping", "Scheduled maintenance: syncing a watchlist, expiring stale data."),
    ], cols=3, h=2.7)
    T.bullets(s, [
        ("Remote agents must fail loudly: ", "never close a case as if containment happened when the agent is down."),
        ("Credentials expire silently: ", "least-privilege service accounts, expiry calendared, auth failures alerted."),
    ], y=T.CONTENT_Y + 3.25, size=18.5)

    # 18 — The governing principle
    s = T.content_slide(prs, "The governing principle", SHORT, nxt(), TOTAL,
        "Automation decides how fast; humans decide whether. The governing principle is worth printing on the SOC wall: automate enrichment fully, automate containment conditionally, never automate irreversible deletion without approval. Enrichment is read-only, so run it always and immediately. Containment is reversible but disruptive: automate it when confidence is high and the target class is low-risk, gate it when either is doubtful. Irreversible actions always wait for a human. And every gate needs a timeout with a safe default — never let a timeout silently mean approve for irreversible actions.",
        f"{SOAR} §5")
    T.quote(s, "Automate enrichment fully, containment conditionally, never irreversible deletion without approval.",
            T.MARGIN, T.CONTENT_Y + 0.15, T.CONTENT_W, size=22)
    tiers = [
        ("1 · Read-only — automate fully", "Enrichment: lookups, context, scoping searches. Run always, immediately, without asking.", T.ACCENT),
        ("2 · Reversible — automate conditionally", "Containment: isolate, disable, revoke. Auto on high confidence + low-risk targets; gate servers.", T.BORDER),
        ("3 · Irreversible — never without approval", "Permanent deletion and wiping always wait for a human. Every gate has a timeout with a safe default.", T.CAUTION),
    ]
    y = T.CONTENT_Y + 1.55
    for head, body, edge in tiers:
        T._box(s, T.MARGIN, y, T.CONTENT_W, 1.12, fill=T.SURFACE, line=edge, line_w=1.75, radius=0.06)
        T._text(s, T.MARGIN + 0.3, y + 0.14, T.CONTENT_W - 0.6, 0.4, head, size=18, color=T.ACCENT, bold=True)
        T._text(s, T.MARGIN + 0.3, y + 0.55, T.CONTENT_W - 0.6, 0.45, body, size=16.5)
        y += 1.22

    # 19 — SLAs and timers (example)
    s = T.content_slide(prs, "SLAs and timers", SHORT, nxt(), TOTAL,
        "SLA definitions attach timers to cases by priority. These numbers are an example from the guide, not a recommendation for your SOC: critical acknowledged in fifteen minutes and contained in one hour; medium acknowledged in four hours. Response SLA measures time to first meaningful action; resolution SLA measures time to closure with a reason. Pause conditions stop the clock as explicit states, not analyst discretion, or reporting becomes fiction. Escalate at seventy-five percent, page at breach — and if approval latency breaches the containment SLA, fix staffing or gating, not the SLA.",
        f"{SOAR} §6", purpose="Example timers — not a recommendation for your SOC")
    T.metric_cards(s, [
        ("15 min", "critical: acknowledge", "example"),
        ("1 h", "critical: contain", "example"),
        ("4 h", "medium: acknowledge", "example"),
        ("75%", "notify queue lead", "page duty manager at breach"),
    ], y=T.CONTENT_Y + 0.35, h=2.0)
    T.bullets(s, [
        ("Two clocks: ", "response SLA (first meaningful action) and resolution SLA (closure with a reason)."),
        ("Pause states are explicit: ", "waiting on a user, a vendor or business approval — not analyst discretion."),
        ("Set timers from measured baselines ", "and review breaches weekly; fix gating or staffing, not the SLA."),
    ], y=T.CONTENT_Y + 2.85, size=18.5)

    # 20 — Pattern A: Phishing triage
    s = T.content_slide(prs, "Pattern A: Phishing triage", SHORT, nxt(), TOTAL,
        "Pattern A triggers on a user-reported email or an email-gateway alert. The playbook extracts entities — sender, URLs, attachment hashes, recipients — enriches them with VirusTotal and Google Threat Intelligence verdicts, Mandiant context and authentication headers, then scores the verdict. Benign mail notifies the reporter and closes; suspicious mail goes to analyst review with an evidence view; malicious mail triggers an estate-wide recipient and click search. The approval gate sits before purge and block, because purging legitimate mail estate-wide is the classic SOAR own-goal. Clickers hand off to the identity pattern.",
        f"{SOAR} §7.1")
    flow2(s, ["Reported email ingested", "Extract entities: sender, URLs, hashes", "Enrich: VT/GTI, Mandiant, auth headers",
              "Verdict score: benign / suspicious / malicious", "Search estate: recipients + clicks", "Approval gate: purge + block",
              "Clicks? Identity pattern", "Notify + close with metrics"],
          alt="Phishing triage playbook flow")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.6,
            "Gate before purge: purging legitimate mail estate-wide is the classic SOAR own-goal.",
            size=17, color=T.ACCENT, bold=True)

    # 21 — Pattern B: Malware containment
    s = T.content_slide(prs, "Pattern B: Malware containment", SHORT, nxt(), TOTAL,
        "Pattern B triggers on an EDR detection or a high-confidence YARA-L rule such as shadow-copy deletion, LSASS access or a TI hash match. Enrichment gathers host criticality, user context and hash verdicts. Then comes the fork that makes section five's principle concrete: confidence times host class. High confidence on a workstation auto-isolates via EDR; a server or an uncertain case goes to an approval gate, because a wrong workstation isolation costs one user's afternoon while a wrong server isolation costs a business service. After isolation, scope other hosts, collect a triage package, and close only when eradication is confirmed.",
        f"{SOAR} §7.2")
    flow2(s, ["EDR / SIEM detection", "Enrich: host criticality, hash verdicts", "Fork: confidence × host class",
              "High + workstation → auto-isolate", "Server / uncertain → approval gate", "Scope: other hosts with same hash/IOC",
              "Collect triage package", "Eradication confirmed → release + close"],
          alt="Malware containment playbook flow")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.6,
            "Wrong workstation isolation = one afternoon. Wrong server isolation = a business service.",
            size=17, color=T.ACCENT, bold=True)

    # 22 — Pattern C: Identity compromise
    s = T.content_slide(prs, "Pattern C: Identity compromise", SHORT, nxt(), TOTAL,
        "Pattern C triggers on identity detections: brute-force-then-success, spray-then-success, impossible travel with corroboration, MFA fatigue with approval, or a privileged group add. Enrichment pulls recent logons, devices, risk and privileges. If compromise looks unlikely, a user check-in multi-choice step asks the user directly — that check-in resolves most impossible-travel noise without a reset, and the answer lands on the wall as data. If compromise looks likely, an approval gate precedes session revocation and password reset, then persistence checks cover MFA methods, mailbox rules and group memberships before closure.",
        f"{SOAR} §7.3")
    flow2(s, ["Identity detection", "Enrich: logons, devices, risk, privileges", "Compromise likely?",
              "Unlikely → user check-in (multi-choice)", "User confirms → close benign TP", "Likely → approval gate: revoke + reset",
              "Check persistence: MFA, mailbox rules, groups", "Notify user + manager, close"],
          alt="Identity compromise playbook flow")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.6,
            "The user check-in resolves most impossible-travel noise — structured answers, filed as data.",
            size=17, color=T.ACCENT, bold=True)

    # 23 — Five habits
    s = T.content_slide(prs, "Five habits that survive production", SHORT, nxt(), TOTAL,
        "Five habits separate playbooks that survive production from demo-ware. Enrichment-first: gather context before any decision, because it is risk-free and makes every later branch smarter. Idempotent actions: running a step twice must be safe, because playbooks retry and triggers double-fire. Failure branches: every call can fail, so retry with backoff, fall back to a manual case task, and notify the owner. Dedup before notify, because spam trains users to ignore the SOC. And auto-close known-benign cases with an audit trail, QA-sampled so the closures stay trustworthy.",
        f"{SOAR} §7.4")
    T.numbered_steps(s, [
        ("Enrichment-first", "gather context before any decision; risk-free, and every later branch gets smarter."),
        ("Idempotent actions", "running a step twice must be safe — isolate an isolated host, purge a purged message."),
        ("Failure branches", "retry with backoff, fall back to a manual task, notify the owner. Silent stops are worse than none."),
        ("Dedup before notify", "check prior notification before sending again; spam trains users to ignore the SOC."),
        ("Auto-close with an audit trail", "record verdict, evidence and rule on the wall; QA-sample the closures."),
    ])

    # 24 — Phishing verdict scoring
    _, score_rows = X.md_table(SOAR, "8. Worked walkthrough", 0)
    _, thresh_rows = X.md_table(SOAR, "8. Worked walkthrough", 1)
    s = T.content_slide(prs, "Phishing walkthrough: the verdict", SHORT, nxt(), TOTAL,
        "The walkthrough scores the evidence with a starting table — tune the weights to your environment and your gateway's reliability. A malicious attachment hash scores plus fifty; a malicious URL or domain plus forty; a credential-harvest detonation plus forty; a DMARC failure with a lookalike sender domain plus twenty-five; a sender domain registered under thirty days plus fifteen. Clean signals subtract: aligned authentication from a known sender minus thirty, a known-good signed attachment minus twenty. Sixty or more is malicious, twenty-five to fifty-nine is suspicious and goes to analyst review, under twenty-five is benign.",
        f"{SOAR} §8")
    mini_table(s, ["Signal", "Points"], [[clean(r[0]), clean(r[1])] for r in score_rows],
               y=T.CONTENT_Y + 0.05, h=3.1, col_widths=[4.2, 0.8], font=14, alt="Phishing verdict scoring signals")
    mini_table(s, ["Total score", "Verdict", "Route"], [[clean(c) for c in r] for r in thresh_rows],
               y=T.CONTENT_Y + 3.35, h=1.55, col_widths=[1.2, 1.4, 3.2], font=14, alt="Verdict thresholds and routes")
    T._text(s, T.MARGIN, T.CONTENT_Y + 5.0, T.CONTENT_W, 0.35,
            "A starting table — tune the weights to your environment and your gateway's reliability.",
            size=15.5, color=T.MUTED)

    # 25 — Phishing timeline (illustrative)
    s = T.content_slide(prs, "Phishing walkthrough: the timeline", SHORT, nxt(), TOTAL,
        "Say this aloud: these times are illustrative for a tuned deployment; the sequence and the automated-versus-manual split are the point. The connector creates the case at two minutes, enrichment and the verdict score of eighty-five land at five, the estate search finds thirty-four recipients at seven, and two clicks at nine. At fourteen minutes the analyst reviews the evidence view and approves purge and block — the one manual gate. Purge completes at seventeen, identity actions at twenty, and the case closes at twenty-two. Worked manually this case takes forty-five to ninety minutes and still misses recipients.",
        f"{SOAR} §8", purpose="Illustrative, tuned deployment — sequence is the point")
    T.timeline(s, [
        ("0:02", "Case created"),
        ("0:05", "Score 85 → malicious"),
        ("0:07", "34 recipients found"),
        ("0:09", "2 users clicked"),
        ("0:14", "Analyst approves purge + block"),
        ("0:17", "Purge + block done"),
        ("0:20", "Identity: revoke + reset"),
        ("0:22", "Closed: true positive"),
    ], y=T.CONTENT_Y + 1.7, alt="Phishing walkthrough timeline")
    # highlight the manual gate (5th marker): outline only, no fill over the labels
    w = T.CONTENT_W / 8
    cx = T.MARGIN + w * 4 + w / 2
    hl = T._box(s, cx - w / 2 + 0.04, T.CONTENT_Y + 0.95, w - 0.08, 2.6, fill=T.BG, line=T.ACCENT, line_w=2.0, radius=0.08)
    hl.fill.background()
    T._text(s, cx - w / 2 + 0.08, T.CONTENT_Y + 3.62, w - 0.16, 0.35, "manual gate", size=13, color=T.ACCENT, bold=True, align=PP_ALIGN.CENTER)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 0.6,
            [[("Manual handling: ", {"bold": True}), ("45–90 min — and still misses recipients.   ", {}),
              ("Playbook: ", {"bold": True}), ("~22 min, illustrative for a tuned deployment.", {})]],
            size=19)

    # 26–27 — Rules → playbook tables
    _, rule_rows = X.md_table(SOAR, "9. Unified SIEM + SOAR workflows", 0)
    rule_rows = [[clean(c) for c in r] for r in rule_rows]
    s = T.content_slide(prs, "Every rule needs a response (1/2)", SHORT, nxt(), TOTAL,
        "The unified model pays off when detection and response are designed together. Each rule in the SecOps pack maps to a playbook with an automation posture. Rule one, brute force then success, goes to identity compromise with gated revocation. Spraying alone is a contributor: enrich and watch, paging only on the spray-then-success variant. Impossible travel starts with a user check-in. LSASS access and shadow-copy deletion go to malware containment — auto-isolate workstations, gate servers. Audit-log clearing enriches and scopes first, isolating only on corroboration. Building this table for your own rules is the fastest way to find detections with no response plan.",
        f"{SOAR} §9")
    T.table(s, ["Rule (pack #)", "Playbook", "Automation posture"], rule_rows[:7],
            col_widths=[1.6, 1.7, 2.7], font=14, alt="Rules 1 to 7 mapped to playbooks")
    s = T.content_slide(prs, "Every rule needs a response (2/2)", SHORT, nxt(), TOTAL,
        "Rules eight to fourteen complete the mapping. A privileged group add always gates, with the change ticket verified automatically. DNS tunnelling and large outbound transfers enrich and scope, with blocks and isolation gated. Beaconing gets enrichment and analyst review, with containment on confirmation. A mailbox forwarding rule gates removal and reset as a business-email-compromise response. A TI indicator match first confirms allowed versus blocked. And rule fourteen, risk accumulation, is a contributor only: its playbook is enrichment and the weekly risk review, not containment. Forcing every rule into a response playbook misunderstands risk-based alerting.",
        f"{SOAR} §9")
    T.table(s, ["Rule (pack #)", "Playbook", "Automation posture"], rule_rows[7:],
            col_widths=[1.6, 1.7, 2.7], font=14, alt="Rules 8 to 14 mapped to playbooks")

    # 28 — Measure SOAR like a system
    s = T.content_slide(prs, "Measure SOAR like a system", SHORT, nxt(), TOTAL,
        "Measure SOAR like a system, not a vibe. Six metrics cover most of it. MTTR by playbook and priority, because aggregates hide the one broken pattern. Automation rate per playbook — a falling rate signals a broken integration. Analyst time saved, measured on sampled manual cases and reported with its method, or it is marketing. Approval latency, usually the largest part of containment time and a staffing number, not a technology one. Playbook failure rate by action. And auto-close accuracy: QA-sample five to ten percent of auto-closures weekly and track the overturn rate — that is what makes auto-close trustworthy.",
        f"{SOAR} §10")
    T.card_grid(s, [
        ("MTTR by playbook", "Creation to containment and closure, per playbook and priority. Aggregates hide the broken pattern."),
        ("Automation rate", "Share of steps completed without analyst touch. A falling rate signals a broken integration."),
        ("Analyst time saved", "Sampled manual handling time × automated volume — report the method with the number."),
        ("Approval latency", "Gate firing to decision. Usually the largest part of containment time; a staffing number."),
        ("Playbook failure rate", "Errored runs by playbook and action. Fix engineering before widening triggers."),
        ("Auto-close accuracy", "QA-sample 5–10% of auto-closures weekly; track the overturn rate."),
    ], cols=3)

    # 29 — Pitfalls + Gemini
    s = T.content_slide(prs, "Pitfalls + Gemini", SHORT, nxt(), TOTAL,
        "Seven pitfalls recur. Over-automation: automating at a confidence the detection has not earned — earn automation in stages on measured precision. Brittle integrations: APIs change and tokens expire at 03:00 during the incident. Grouping errors in both directions. No failure branches: the happy path works in the demo. No version control: export playbooks to Git and review like code. Notification spam. And unowned playbooks: every playbook gets a named owner and review date. On Gemini, one hedged line only: Google has been adding assistance — case summarisation, natural-language search and drafting among announced directions — verify current, and treat generated output as drafts to verify.",
        f"{SOAR} §11–§12")
    two_col(s, "Pitfalls",
            [("Over-automation: ", "earn automation in stages on measured precision."),
             ("Brittle integrations: ", "failure branches, expiry alerting, health checks, manual fallback."),
             ("Grouping errors: ", "over-grouping hides incidents; under-grouping splits them."),
             ("No failure branches / no version control: ", "every condition gets an else; export to Git, review, rehearse rollback."),
             ("Notification spam + unowned playbooks: ", "dedup-before-notify; named owner and review date for each.")],
            "Gemini",
            ["Google has been adding Gemini assistance to SecOps — case summarisation, natural-language search, and playbook/rule drafting among announced directions. Treat generated summaries as drafts to verify against case evidence. †"],
            h=4.3)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.65)

    # 30 — Interview angles + Closing
    s = T.content_slide(prs, "Closing: where to go next", SHORT, nxt(), TOTAL,
        "You can now design the response half of a SecOps deployment: grouping that turns alerts into workable cases, enrichment that runs instantly and fully automatically, containment behind approval gates with safe timeout defaults, and closure reasons feeding rule tuning. Practise the interview angles aloud: detection versus alert versus case; how to test a playbook safely; which actions to automate and which to gate; and walking through phishing response end to end. Next in the series, deck 03 covers IBM QRadar on the shared platform skeleton. Pick a good first issue and contribute — the ten-minute path is in CONTRIBUTING.md.",
        f"{SOAR} §Summary + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/siem-platforms/google-secops-soar.md is this deck's source. Licence: MIT."),
        ("Go deeper", "Next: Deck 03 IBM QRadar. Pair this deck with Deck 01 (SecOps) and the 14-rule SecOps pack mapped in §9."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Build the rule→playbook table for your own rules."),
        ("Interview angle", "“Which SOAR actions would you fully automate, and which would you gate?” — enrichment fully, containment conditionally, deletion never without approval."),
    ], cols=4, h=3.1)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.6, T.CONTENT_W, 1.3,
            "Practise aloud: detection vs alert vs case · test a playbook safely · automate vs gate · automate phishing response\nSister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=16.5, color=T.MUTED, line_spacing=1.25)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
