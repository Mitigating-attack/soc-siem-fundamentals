"""Deck 07 — From Repo to Offer: SOC Career & Interview Prep.

Outline: presentations/DESIGN.md §2 (Deck 07, 27 slides; slides 10-16
are the Concepts, with examples expansion). Built from this repo's
learning path and SIEM-platforms interview angles, plus the sister
repo soc-interview-playbook chapters 02, 03, 05 and 07. Speaker notes
end with the source file + section. Honest scope throughout: this
deck builds demonstrable skill; it does not promise a job.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T
import extract as X

SHORT = "07 · SOC Career & Interview Prep"
TOTAL = 27
SEC_README = "guides/siem-platforms/README.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"
SECOPS = "guides/siem-platforms/google-secops.md"
SOAR = "guides/siem-platforms/google-secops-soar.md"
QRADAR = "guides/siem-platforms/ibm-qradar.md"
FORTI = "guides/siem-platforms/fortisiem.md"
WAZUH = "guides/siem-platforms/wazuh.md"
PB02 = "soc-interview-playbook/chapters/02-how-soc-hiring-works.md"
PB03 = "soc-interview-playbook/chapters/03-daily-work-playbook.md"
PB05 = "soc-interview-playbook/chapters/05-live-triage-scenarios.md"
PB07 = "soc-interview-playbook/chapters/07-30-day-prep-plan.md"
GUIDE07 = "guides/07-detection-rules-explained.md"


def lab_strip(slide, text, y=T.CONTENT_Y + 4.35):
    T._box(slide, T.MARGIN, y, T.CONTENT_W, 0.85, radius=0.08)
    T._text(slide, T.MARGIN + 0.3, y + 0.14, T.CONTENT_W - 0.6, 0.6,
            [[("Lab exercise:  ", {"color": T.ACCENT, "bold": True}), (text, {})]],
            size=16.5, line_spacing=1.12)


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def qa_cards(slide, pairs):
    """Two Q&A cards stacked: Q bold 18pt, answer gist <=30 words at 16pt."""
    y = T.CONTENT_Y + 0.25
    h = (T.CONTENT_H - 0.75) / 2
    for i, (q, a) in enumerate(pairs):
        yy = y + i * (h + 0.3)
        T._box(slide, T.MARGIN, yy, T.CONTENT_W, h, radius=0.06)
        T._text(slide, T.MARGIN + 0.3, yy + 0.2, T.CONTENT_W - 0.6, 0.55,
                f"Q{i + 1}.  {q}", size=18, color=T.ACCENT, bold=True)
        T._text(slide, T.MARGIN + 0.3, yy + 0.85, T.CONTENT_W - 0.6, h - 1.0,
                a, size=16, color=T.TEXT, line_spacing=1.18)
    T.set_alt(slide.shapes[-1], "Interview Q&A cards: " + " | ".join(q for q, _ in pairs))


def two_col(slide, left_head, left_items, right_head, right_items):
    gap = 0.35
    w = (T.CONTENT_W - gap) / 2
    h = T.CONTENT_H - 0.4
    for i, (head, items, hcol) in enumerate([
            (left_head, left_items, T.ACCENT), (right_head, right_items, T.MUTED)]):
        x = T.MARGIN + i * (w + gap)
        T._box(slide, x, T.CONTENT_Y + 0.2, w, h, radius=0.05)
        T._text(slide, x + 0.3, T.CONTENT_Y + 0.42, w - 0.6, 0.5, head,
                size=19, color=hcol, bold=True)
        paras = [[("▸ ", {"color": hcol, "bold": True}), (it, {})] for it in items]
        T._text(slide, x + 0.3, T.CONTENT_Y + 1.05, w - 0.55, h - 1.25, paras,
                size=16.5, space_after=11, line_spacing=1.14)
    T.set_alt(slide.shapes[-1], f"Two columns: {left_head} versus {right_head}")


def chevrons_shifted(slide, steps, y, active=None, alt="Phases"):
    """Theme chevrons with text shifted right so dark active text clears the notch."""
    from pptx.enum.shapes import MSO_SHAPE
    n = len(steps)
    w = T.CONTENT_W / n + 0.18
    h = 1.15
    for i, s in enumerate(steps):
        x = T.MARGIN + i * (T.CONTENT_W / n)
        is_active = (active is not None and i == active)
        sp = slide.shapes.add_shape(MSO_SHAPE.CHEVRON, Inches(x), Inches(y), Inches(w), Inches(h))
        sp.fill.solid(); sp.fill.fore_color.rgb = T.ACCENT if is_active else T.SURFACE
        sp.line.color.rgb = T.BORDER; sp.line.width = Pt(1); sp.shadow.inherit = False
        T._text(slide, x + 0.55, y + 0.12, w - 0.8, h - 0.2, s, size=14.5, bold=True,
                color=T.BG if is_active else T.TEXT, align=PP_ALIGN.CENTER,
                anchor=MSO_ANCHOR.MIDDLE, line_spacing=1.0)
    T.set_alt(slide.shapes[-1], alt + ": " + " → ".join(steps))


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "07", "From Repo to Offer",
                  "SOC Career & Interview Prep — turn this repo and a home lab into interview stories that hold up",
                  "Welcome to the final deck in the series. The earlier decks taught the material: four SIEM platforms, detection engineering, and one shared incident investigated four ways. This deck turns that knowledge into interview performance. We will cover how SOC hiring actually works, the triage method interviewers listen for, the vocabulary that lets you answer across platforms, and a thirty-day plan that ends with stories you can defend under follow-up questions. Everything here is sourced from this repo and its sister interview playbook, and every slide names its source in these notes.",
                  "guides/start-here.md §The path at a glance")
    n = 1  # title slide is slide 1

    # 2 — Honest scope
    s = T.content_slide(prs, "Honest scope", SHORT, nxt(), TOTAL,
        "Start with the honest frame, because interviewers reward it. This deck, the learning path behind it, and the playbook all build demonstrable skill: a working lab, written tickets, queries you can explain. None of them promises anyone a job, and no repository can guarantee one. What you can control is proof. Saying 'in my home lab' plainly, with specific detail about what you built and what broke, is a strong sentence — far stronger than inflated claims. One counting note: this deck uses the current repo counts, 137 explained detections plus 44 platform implementations counted separately, superseding the older count still printed in the playbook README.",
        f"README.md §Learning path + {PB07} §Principles")
    T.quote(s, "‘In my home lab’ is a strong sentence.", T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W)
    T.bullets(s, [
        ("Builds demonstrable skill; does not promise a job. ", "No repository can guarantee one."),
        ("Proof over claims: ", "lab stories, written tickets, queries you can explain line by line."),
        ("Built on 137 explained detections + 44 platform implementations, ", "counted separately: translations, not new detections."),
        ("Honest framing wins: ", "home lab, self-study, volunteer — stated plainly, never inflated."),
    ], y=T.CONTENT_Y + 1.85, size=19)

    # 3 — Tiers
    s = T.content_slide(prs, "Tiers and what each is tested on", SHORT, nxt(), TOTAL,
        "SOCs organise analysts into tiers, and each tier is tested on different things. Tier 1 works the alert queue: triage method, speed with care, knowing when to escalate, and clear writing. Tier 2 investigates escalations properly: correlation, pivoting, scoping beyond one host, containment judgement. Tier 3 hunts, builds detections, and mentors. The key line on this slide: a Tier 1 interview does not expect Tier 3 answers. Saying you would escalate to Tier 2 with a clear timeline and your evidence so far is a correct Tier 1 answer, not a weak one. Pretending to be Tier 3 while missing DNS basics is the classic failure.",
        f"{PB02} §The tiers, and what each one is tested on",
        purpose="“I'd escalate to Tier 2 with a timeline” is a correct L1 answer")
    T.table(s, ["Tier", "The job", "What the interview tests"], [
        ["Tier 1 (L1) — Triage Analyst", "Works the alert queue; closes false positives, escalates the real ones", "Triage method, speed with care, when to escalate, clear writing"],
        ["Tier 2 (L2) — Incident Analyst", "Investigates escalations: timeline, scope, containment, incident record", "Correlation and pivoting, scoping beyond one host, containment judgement"],
        ["Tier 3 (L3) — Senior / Hunter / Engineer", "Hunts hidden threats, builds and tunes detections, mentors L1 and L2", "Hunting hypotheses, detection engineering, ambiguous cases, mentoring"],
    ], col_widths=[1.5, 2.2, 2.2], font=15, header_font=15.5,
        alt="Three SOC tiers, their jobs, and what each tier is tested on")

    # 4 — The four rounds
    s = T.content_slide(prs, "The four rounds", SHORT, nxt(), TOTAL,
        "Most SOC hiring runs in three to four rounds over roughly two to four weeks. The HR screen tests shift availability and motivation — SOCs run around the clock, and that filter is legitimate. The technical screen tests whether you can think in order, name real evidence, and make a call. The practical exercise decides most Tier 1 hires: you triage raw logs, build a timeline, write a query, and produce ticket notes. The panel tests judgement and teamwork through STAR stories. Prepare for each round on its own terms instead of rehearsing one generic answer for all four.",
        f"{PB02} §The interview process, round by round")
    chevrons_shifted(s, ["HR screen\n20–30 min", "Technical screen\n45–60 min",
                   "Practical\n45–90 min", "Manager / panel\n30–45 min"],
               y=T.CONTENT_Y + 0.35, active=2, alt="The four SOC interview rounds with durations")
    T.card_grid(s, [
        ("1 · HR screen", "Shift availability, motivation, basic fit. Have a specific answer for “Why a SOC?” — not “I love cybersecurity”."),
        ("2 · Technical screen", "Think out loud in order. Name exact sources and fields — “4625 by source IP”, not “check the logs”."),
        ("3 · Practical — decides most L1 hires", "Triage raw logs, build a timeline, write a query, verdict with confidence, ticket notes."),
        ("4 · Panel", "STAR stories with specific detail. A wrong escalation, honestly told, scores better than “never been wrong”."),
    ], cols=2, y=T.CONTENT_Y + 1.8, h=1.6)

    # 5 — Rewarded vs penalised
    s = T.content_slide(prs, "Rewarded vs penalised", SHORT, nxt(), TOTAL,
        "Across all rounds, interviewers reward and penalise the same things. They reward structured thinking out loud, exact log sources and fields, verdicts with a confidence level, scoping beyond the single alert, and ticket notes that record what fired, what was checked, and what was found. They penalise jumping to 'block the IP' or 'reimage the machine' before evidence exists, closing as a false positive on one clean reputation lookup, and disabling a noisy rule instead of tuning it narrowly. Notice the pattern: rewarded answers show method and evidence; penalised answers skip both and reach for the dramatic action first.",
        f"{PB02} §What interviewers are really listening for")
    two_col(s, "Rewarded", [
        "Exact log source + field — “4625 grouped by source IP” beats “check the logs”",
        "A verdict with a confidence level and a timestamped timeline",
        "Scoping beyond one host — does the same indicator appear elsewhere?",
        "Decision criteria stated: what would change your mind",
        "Clear ticket notes: what fired, was checked, was found, was done",
    ], "Penalised", [
        "Jumping to “block the IP” or “reimage” before evidence — reimaging destroys evidence",
        "Closing as false positive on one clean reputation lookup",
        "Disabling a noisy rule instead of tuning it narrowly",
        "Tool laundry lists you cannot discuss in any depth",
        "“It passed MFA, so it must be legitimate” — token theft passes MFA without failing it",
    ])

    # 6 — The 2026 shift
    s = T.content_slide(prs, "The 2026 shift", SHORT, nxt(), TOTAL,
        "Hiring has shifted, and the playbook names it directly. Keyword-stuffed CVs and tool laundry lists are now treated as a red flag, because interviewers test the list and it collapses. At the same time, AI and SOAR tooling now performs first-pass enrichment in many SOCs, so the human skill being tested has moved: can you read raw telemetry yourself, and can you verify an automated summary under time pressure instead of repeating it? That is exactly what this repo trains — raw logs first, fields named exactly, verdicts tied to evidence. Depth on two tools beats a list of twelve.",
        f"{PB02} §What interviewers are really listening for")
    T.quote(s, "Keyword-stuffed CVs are now a red flag.", T.MARGIN, T.CONTENT_Y + 0.25, T.CONTENT_W)
    T.card_grid(s, [
        ("AI/SOAR does first-pass enrichment", "Automated lookups and summaries are increasingly the starting point, not the analyst's job."),
        ("You are tested on raw telemetry", "Read the log line, name the field, build the timeline — under time pressure, out loud."),
        ("Verify, don't repeat", "Check the automated summary against evidence. Repeating it uncritically is the new failure mode."),
    ], cols=3, y=T.CONTENT_Y + 1.75, h=3.1)

    # 7 — Triage in 15 minutes
    s = T.content_slide(prs, "Triage in 15 minutes", SHORT, nxt(), TOTAL,
        "Triage is the SOC's most important skill, and this fifteen-minute framework is what interviewers listen for. Validate first: what rule fired, what did it match, is the data behind it real — the alert title is a claim, not a finding. Then scope: who is the user, what is the host, what is normal here. Then correlate and enrich: same indicator elsewhere, reputation, a short timeline, neighbouring evidence from a second source. Then decide with a verdict and confidence. Finally act and record, writing the ticket while the evidence is in front of you. If fifteen minutes is not enough, that is information: note where you got stuck and escalate.",
        f"{PB03} §Triage in 15 minutes")
    T.timeline(s, [
        ("0–2", "Validate: rule logic + raw log, not just the title"),
        ("2–5", "Scope: user, host criticality, baseline"),
        ("5–10", "Correlate: indicator elsewhere, TI, timeline"),
        ("10–13", "Decide: verdict + confidence level"),
        ("13–15", "Act & record: close, monitor, or escalate"),
    ], y=T.CONTENT_Y + 1.7, alt="The 15-minute triage framework in five stages")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.2, T.CONTENT_W, 0.9,
            "Validate → Scope → Correlate → Decide → Escalate. The names vary between SOCs; the order does not.",
            size=18, color=T.MUTED)

    # 8 — Four verdicts
    s = T.content_slide(prs, "Four verdicts", SHORT, nxt(), TOTAL,
        "Every triage ends in one of four verdicts, each stated with a confidence level. True positive, malicious: evidence shows attacker activity, so contain or escalate immediately. True positive, benign: the activity really happened and matches the rule, but it is legitimate — a scheduled vulnerability scan is the classic example. False positive: the rule fired, but the activity did not happen as the rule assumed, for example a parsing error. Inconclusive: the evidence is not enough, so say what is missing and gather it or escalate — never guess. Whichever verdict you choose, write down what would change your mind; that sentence is what makes your ticket useful to the next analyst.",
        f"{PB03} §Minute 10–13: Decide")
    T.card_grid(s, [
        ("TP — malicious", "Evidence shows attacker activity. Contain or escalate immediately."),
        ("TP — benign", "Activity happened and matches the rule, but is legitimate — e.g. a scheduled scan. Document why; consider tuning."),
        ("False positive", "Rule fired, but activity didn't happen as assumed — e.g. a parsing error. Document the cause; raise a tuning suggestion."),
        ("Inconclusive", "Evidence is not enough. Say what's missing; gather it or escalate. “Inconclusive, escalated” is good — “inconclusive, closed” is not."),
    ], cols=4, h=3.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 0.8,
            "Always write what would change your mind — e.g. “if the same IP appears on a second host, escalate to high”.",
            size=17.5, color=T.MUTED)

    # 9 — Rosetta stone as interview weapon
    headers, rows = X.md_table(SEC_README, "Terminology Rosetta stone", 0)
    rows = [[clean(c) for c in r] for r in rows]
    s = T.content_slide(prs, "The Rosetta stone is an interview weapon", SHORT, nxt(), TOTAL,
        "This table is the single most useful page for interviewing across platforms. Whatever tool the interviewer names, you can translate the question into four vocabularies: the data model, the parser, the data source object, the correlation rule, and the alert container. Asked about QRadar offenses, you can contrast them with SecOps cases and Wazuh alert documents. That translation skill signals that you understand the shared job underneath the branding. Pair it with the playbook's advice: depth on two tools beats a list of twelve. Know two columns deeply, and use the table to speak credibly about the other two.",
        f"{SEC_README} §Terminology Rosetta stone + {PB02} §What interviewers are really listening for",
        purpose="Depth on two tools beats a list of twelve")
    T.table(s, ["Concept", "Google SecOps", "IBM QRadar", "FortiSIEM", "Wazuh"], rows[:5],
            col_widths=[1.35, 1.6, 1.45, 1.55, 1.6], font=14,
            alt="Compact Rosetta stone: data model, parser, data source, correlation rule, alert container across four SIEMs")

    # 10–16 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts interviewers probe", SHORT, nxt(), TOTAL,
        "Seven concept families come up again and again, and each question is really testing something specific. Parsing and normalization questions test field discipline: can you tell which field is the attacker and which is the victim? Enrichment questions test context: the same alert on a domain controller and a test VM should not mean the same thing — and stale context makes analytics confidently wrong. Correlation questions test whether you can join events on the right key inside the right window. Tuning questions test measurement: precision and recall, structured exclusions, and whether you would disable a rule instead of fixing it. Testing questions test whether your rule has ever fired on a known positive. MITRE questions test honest mapping and tested coverage, not tag collecting. Metrics questions test whether your definitions are published and stable — answer with numbers: MTTD four minutes, MTTC nine minutes, U1 precision seventy-five percent over thirty days. Answer every one the same way: define it, give a concrete example with real fields or numbers, then say why it matters — and be ready to show the lab exercise behind it.",
        f"{COMMON} §B–§E (Interview angles)",
        purpose="Define → example → why it matters, every time")
    T.table(s, ["Concept", "The probe", "Really testing"], [
        ["Parsing / normalization", "“A rule fires on the wrong user. Debug it.”", "Can you tell which field is the attacker and which is the victim?"],
        ["Enrichment", "“Same alert on a DC and a test VM: what changes?”", "Context: asset criticality, identity, TI — and stale context"],
        ["Correlation", "“Explain correlation.”", "Join key + window + ordering choices"],
        ["Tuning", "“Your rule fires 38 times a week. Fix it.”", "Precision + recall math; exclusions over disabling"],
        ["Testing", "“How do you test a detection?”", "Fixtures, benign triggers, shadow mode"],
        ["MITRE mapping", "“Map this behaviour.”", "Do you only claim what you've tested?"],
        ["Metrics", "“How do you know the SOC is improving?”", "Can you define each number so nobody can fudge it?"],
    ], col_widths=[1.5, 2.3, 2.3], font=14.5, row_h=0.6,
        alt="Six concepts interviewers probe and what each question really tests")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.95, T.CONTENT_W, 0.4,
            "Why it matters: each probe checks whether you can reason from a raw event to a measured outcome — not recite tool buttons.",
            size=15.5, color=T.MUTED)

    s = T.content_slide(prs, "Answer: parsing vs normalization", SHORT, nxt(), TOTAL,
        "Use a thirty-second structure: define, example, why. Define: parsing cuts raw log text into named fields; normalization maps each vendor's fields and values into one common model. Example: a Windows 4625 for svc-backup from 203.0.113.9 parses into account, source address and result, then normalizes to target dot user dot userid, principal dot ip, and a failure action — the same facts a Linux sshd line would yield after its decoder. Why, with the trap: map semantics, not names. In 4625, IpAddress, 203.0.113.9, is the attacker; the server's own address, 10.0.5.23, is the target. Map 10.0.5.23 into the source field and U1 treats the victim as the attacker — detections fire on the wrong entity, which the guides call worse than no detection. Preserve the raw event so a wrong parser can be fixed and re-run.",
        f"{COMMON} §B")
    T.numbered_steps(s, [
        ("Define (10s)", "parsing cuts text into named fields; normalization maps vendor fields into one common model."),
        ("Example (15s)", "4625: svc-backup + 203.0.113.9 + fail → target.user.userid, principal.ip, action = BLOCK."),
        ("Why + trap (5s)", "map semantics, not names — the actor's IP, not any IP in the log; a mis-map fires on the wrong entity."),
    ], y=T.CONTENT_Y + 0.2)
    T.flow(s, ["Raw 4625\nsvc-backup, 203.0.113.9", "Parsed fields\naccount · source · result", "Normalized model\ngeneric names: user · src_ip · fail", "Rule tests fields\nU1 join on user + source"],
           y=T.CONTENT_Y + 2.8, alt="Parsing then normalization then detection flow")
    lab_strip(s, "parse one raw log by hand — write every field, then its normalized name, and mark which IP is the actor's.")

    s = T.content_slide(prs, "Answer: explain correlation", SHORT, nxt(), TOTAL,
        "Structure the answer in three shapes, then prove it with Night Shift. A single-event rule fires on one record. A threshold rule counts inside a window. A sequence rule requires events in an order. Night Shift is a sequence: fourteen failed logons for svc-backup from 203.0.113.9 between 02:10 and 02:13, a success at 02:13, and the U1 alert at 02:14. One failed logon is a mistyped password; the sequence is a guessed password working. Then name the correlation key, because that is the follow-up: join on the user and source for guessing — SecOps keys on the user alone, the other dialects on user plus source — or join on the source IP and count distinct users, ten or more, for the spraying variant. The key choice decides which attack the rule can see.",
        f"{SECOPS} §6 + §5.6 (Spray variant)")
    T.bullets(s, [
        ("Three shapes: ", "single event · threshold (count in a window) · sequence (order matters)."),
        ("Night Shift example: ", "14 fails 02:10–02:13 → success 02:13 → U1 alert 02:14. One fail is a typo; the sequence is the attack."),
        ("Name the key: ", "user + source catches guessing; src_ip + ≥10 distinct users catches spraying."),
    ], y=T.CONTENT_Y + 0.1, size=18, gap=8)
    T.timeline(s, [
        ("02:10", "First failure: 203.0.113.9 → svc-backup"),
        ("02:10–02:13", "14 failures accumulate"),
        ("02:13", "Successful logon (4624)"),
        ("02:14", "U1 alert: brute force → success"),
    ], y=T.CONTENT_Y + 3.15, alt="Correlation example: failures, success, alert")
    lab_strip(s, "write the sequence in any dialect from the neutral spec — Sigma temporal_ordered or a YARA-L match on the user — and state your key.", y=T.CONTENT_Y + 4.45)

    s = T.content_slide(prs, "Answer: how do you tune a noisy rule?", SHORT, nxt(), TOTAL,
        "Answer with a STAR story, and label it honestly as the worked example you will adapt with your own lab numbers. Situation: the rule fires thirty-eight alerts a week and only three are real, a precision of about eight percent, so analysts have started ignoring it. Task: cut the noise without missing real attacks — never simply disable the rule. Action, in the guide's tuning order: tighten the logic so a success must follow the failures; add a structured exclusion scoped narrowly — jump-host sources, and svc-backup only when the source is the backup VLAN — with an owner and an expiry; then adjust the threshold from measured data. Result in the worked example: four alerts a week, three real, precision seventy-five percent — and a stated guardrail: precision counts alerts that were real, recall counts real attacks that alerted, and tuning raises one while risking the other, so the known positive, Night Shift, must still fire after the change; a threshold past fourteen would have hidden it. Measure, don't feel: precision before and after, from dispositions.",
        f"{GUIDE07} §False positives and tuning + {SECOPS} §5.5")
    T.card_grid(s, [
        ("S · Situation", "38 alerts/week, 3 real.\nPrecision 3 ÷ 38 ≈ 8%.\nAnalysts are ignoring the rule. (Worked example — adapt with your lab numbers.)"),
        ("T · Task", "Cut the noise without missing attacks.\nDisabling the rule is not tuning — it deletes the true positives too."),
        ("A · Action", "1. Tighten logic: success must follow failures.\n2. Exclude jump-host sources and svc-backup from the backup VLAN only; owner + expiry.\n3. Adjust threshold from data."),
        ("R · Result", "4 alerts/week, 3 real, precision 75% (worked example).\nGuardrail: threshold past 14 would hide Night Shift — recall checked with the known positive."),
    ], cols=4, h=3.3)
    lab_strip(s, "run one lab rule for a week; record alerts and true positives, make one tuning change, and recompute precision.")

    s = T.content_slide(prs, "Answer: how do you test a detection?", SHORT, nxt(), TOTAL,
        "Walk the ladder in order, exactly as the SecOps guide's interview angle does. Editor test run first: fastest loop for syntax and logic. Then retrohunt thirty to ninety days of history to measure precision against real traffic. Then a benign-trigger positive test: twelve bad passwords on a test account must fire the rule. Then live with alerting off — shadow mode — review the matches, tune, and only then promote to paging. The fixtures make it concrete: twelve failures plus one success must produce exactly one detection with failed_count twelve and risk eighty; nine failures followed by a success must produce none, testing the threshold; twelve failures with no success must produce none, testing the sequence. Each negative isolates one condition. Close with the line interviewers remember: a rule that has never fired on a known positive is untested.",
        f"{SECOPS} §5.5 (Interview angle)")
    chevrons_shifted(s, ["Editor test", "Retrohunt 30–90d", "Benign trigger", "Shadow mode", "Promote"],
               y=T.CONTENT_Y + 0.3, active=2, alt="The five-step detection testing ladder")
    T.bullets(s, [
        ("Positive fixture: ", "12× 4625 + 1× 4624 → exactly 1 detection, failed_count = 12, risk 80."),
        ("Boundary fixtures: ", "9 fails + success → none (threshold); 12 fails, no success → none (sequence). Expectations written before the test."),
        ("The line to close on: ", "“A rule that has never fired on a known positive is untested.”"),
    ], y=T.CONTENT_Y + 1.9, size=18, gap=8)
    lab_strip(s, "build the fixture in Wazuh logtest from tests/wazuh/ — 10× 4625 then 4624; check levels 5, 10, then 14 on the success.")

    s = T.content_slide(prs, "Answer: MITRE mapping and coverage", SHORT, nxt(), TOTAL,
        "Map the behaviour, not the tool. Many failed logons followed by a success for one account is T1110.001, Brute Force: Password Guessing, under Credential Access. Say what it is not: it is not T1110.004 credential stuffing, because guessing one account is a different behaviour from replaying leaked credential pairs. Then coverage: a technique counts as covered only when data flows, the rule is live, and its benign-trigger test passes — rule-exists does not equal covered. Documented coverage is the Navigator layer generated from the rule packs; deployed coverage is the same aggregation over live rules; the difference is the deployment backlog. Pin the version: this repo pins ATT&CK v20 because releases move IDs, and an unpinned claim drifts silently.",
        f"{COMMON} §D")
    T.metric_cards(s, [
        ("T1110.001", "Password Guessing", "U1: 10+ failures → success"),
        ("≠ T1110.004", "not credential stuffing", "claim only what the rule detects"),
        ("v20", "ATT&CK version pin", "IDs move between releases"),
    ], y=T.CONTENT_Y + 0.15, h=1.85)
    T.bullets(s, [
        ("Covered means tested: ", "data flows + rule live + benign-trigger test passes. Rule-exists ≠ covered."),
        ("Documented vs deployed: ", "Navigator layer from packs vs live rules — the gap is the deployment backlog."),
    ], y=T.CONTENT_Y + 2.3, size=18, gap=8)
    lab_strip(s, "map 3 of your lab rules — technique, data source, tested? — and mark one honest gap you cannot yet claim.")

    s = T.content_slide(prs, "Answer: metrics that matter", SHORT, nxt(), TOTAL,
        "Define each metric once and publish the definition next to the dashboard. MTTD is the mean of first alert minus earliest malicious event, over confirmed incidents. MTTA is acknowledged minus alert created, tracked by severity with the ninetieth percentile. MTTC is containment minus alert created. Rule precision is true positives divided by all alerts per rule over thirty days, from dispositions; below thirty percent for two months means rework. Night Shift gives worked numbers: the first malicious event at 02:10 and the U1 alert at 02:14 make MTTD four minutes; containment nine minutes after the alert makes MTTC nine minutes, as recorded in the guide. Warn against gaming: start the clock at the 02:13 trigger event instead of the earliest malicious event at 02:10, and MTTD appears to drop from four minutes to one while nothing improves. MTTR is ambiguous — ask whether it means to containment, which is MTTC, or to closure; the SOAR guide uses creation to containment. Never change a definition silently.",
        f"{SECOPS} §10 + {COMMON} §E")
    T.table(s, ["Metric", "Definition", "Night Shift / worked value"], [
        ["MTTD", "Mean (first alert − earliest malicious event)", "02:14 − 02:10 = 4 min"],
        ["MTTA", "Mean (acknowledged − alert created), by severity", "Track P90, not just the mean"],
        ["MTTC", "Mean (containment − alert created)", "9 min (recorded in the guide)"],
        ["Rule precision", "TP ÷ (TP + FP) per rule, 30 days", "<30% for 2 months → rework"],
        ["MTTR", "Ambiguous — to containment (= MTTC) or to closure?", "SOAR guide §10: creation → containment"],
    ], col_widths=[1.3, 2.6, 2.2], font=14.5, row_h=0.62,
        alt="MTTD, MTTA, MTTC and rule precision definitions with Night Shift values")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.8, T.CONTENT_W, 0.55,
            "Gaming warning: clock from 02:13 instead of 02:10 → MTTD “drops” 4 → 1 min, nothing improved. Precision = alerts that were real; recall = real attacks that alerted.",
            size=15.5, color=T.CAUTION)
    lab_strip(s, "compute precision for one lab rule over a week from your dispositions: TP ÷ (TP + FP), with the definition written down.", y=T.CONTENT_Y + 4.45)

    # 17 — QA: concepts
    s = T.content_slide(prs, "Interview angles: concepts", SHORT, nxt(), TOTAL,
        "These two questions come straight from the Common Concepts guide, and both test whether you understand the shared job rather than one vendor's buttons. For agent versus syslog, the strong answer names what the agent buys you — channel selection, event-ID filtering at source, local buffering, health reporting — and what syslog shippers cost: a translation layer and lost event structure. Either way, monitor silence. For rolling out a detection, walk the lifecycle in order: data check, write, test, shadow mode measuring precision, tune with structured exclusions, promote, then review. The same answer works in every SIEM; only the buttons differ, and saying so shows range.",
        f"{COMMON} §A + §C")
    qa_cards(s, [
        ("Agent vs syslog — which do you prefer for Windows servers?",
         "Agent: richer context — channel selection, event-ID filtering at source — plus local buffering and health reporting. Syslog shippers add translation and lose event structure. Either way, monitor silence."),
        ("How do you roll out a new detection safely?",
         "Data-check fields, write, test on samples and history, shadow-mode to measure precision, tune with owned, expiring exclusions, promote, then review precision monthly. Only the buttons differ per SIEM."),
    ])

    # 18 — QA: SecOps + SOAR
    s = T.content_slide(prs, "Interview angles: SecOps + SOAR", SHORT, nxt(), TOTAL,
        "The first question tests debugging order. When a detection stops firing after a firewall upgrade, check pipeline health before rule logic: source volume, parser failure rate, and completeness of the fields the rule tests. Format drift after vendor upgrades is the most common cause of silently broken detections, and naming that first shows operational maturity. The second question tests automation judgement. Enrichment is read-only, so automate it fully. Containment is conditional: auto-isolate workstations on high-confidence signals, but gate servers and privileged accounts. Irreversible deletion never runs without approval, and every gate needs a stated timeout default. That three-tier answer is the governing principle of the SOAR guide.",
        f"{SECOPS} §3 + {SOAR} §5")
    qa_cards(s, [
        ("A detection stopped firing after a firewall upgrade. First checks?",
         "Pipeline health before rule logic: source volume, parser failure rate, completeness of the fields the rule tests. Format drift after vendor upgrades silently breaks detections most often."),
        ("Which SOAR actions would you fully automate, and which would you gate?",
         "Enrichment fully — read-only, seconds compound. Containment conditionally: auto-isolate workstations on high-confidence signals, gate servers and privileged accounts. Irreversible deletion never without approval; state every gate's timeout default."),
    ])

    # 19 — QA: QRadar
    s = T.content_slide(prs, "Interview angles: QRadar", SHORT, nxt(), TOTAL,
        "QRadar questions probe whether you understand its incident container. An offense is not an alert: rule responses contribute events and flows to a single offense indexed on one field, such as source IP, and scored by magnitude — relevance plus severity plus credibility. You triage offenses, not individual rule firings; the rule decides what is suspicious, the indexing decides how it groups. For tuning, never reach for disable. Fix the matching test in the building block or add a false-positive guard, verify the network hierarchy and indexing, shadow-mode the change, and measure false-positive closures before and after. Disabling loses the true positives the rule exists for.",
        f"{QRADAR} §6 (incl. offense interview angle)")
    qa_cards(s, [
        ("What is an offense, and how is it different from an alert?",
         "An offense is QRadar's incident container: rule responses contribute events to one offense indexed on a field, scored by magnitude. You triage offenses, not individual rule firings."),
        ("Tune a noisy offense without disabling the rule?",
         "Fix the matching test in the building block or add a false-positive guard, verify hierarchy and indexing, shadow-mode the change, and measure false-positive closures before and after."),
    ])

    # 20 — QA: FortiSIEM
    s = T.content_slide(prs, "Interview angles: FortiSIEM", SHORT, nxt(), TOTAL,
        "FortiSIEM's interview questions revolve around context. Why does the CMDB matter? Because rules can condition on device type, criticality, and business service, not just event fields: ten failures against a tier-1 identity server are a different severity from ten failures anywhere. The cost is that detections inherit your inventory's accuracy, so a stale CMDB silently degrades detection. The CDN question tests threat-intel judgement. A TI match on shared infrastructure is a feed-quality incident, not a compromise verdict: check indicator age and confidence, count distinct internal hosts, expire or down-tier the entry — and keep the host investigation open until the host's own behaviour is explained. Never just delete the indicator and close the ticket.",
        f"{FORTI} §4 + §7")
    qa_cards(s, [
        ("Why does CMDB matter for detection?",
         "Rules condition on device type, criticality and business service, not just event fields: ten failures against a tier-1 identity server outrank ten failures anywhere. Detections inherit inventory accuracy."),
        ("A TI rule fires on a CDN address. What now?",
         "Treat it as a feed-quality incident: check indicator age and confidence, count distinct internal hosts, expire or down-tier the entry — and keep investigating the host's behaviour before closing."),
    ])

    # 21 — QA: Wazuh
    s = T.content_slide(prs, "Interview angles: Wazuh", SHORT, nxt(), TOTAL,
        "Wazuh questions test whether you understand its two-stage engine. A decoder turns a raw log line into named fields; a rule is a condition over those fields that assigns a level and decides whether an alert exists. Debugging order is always decoder first: if the field is not extracted, no rule can see it. The active-response question tests safety judgement. A wrong rule becomes a wrong action at machine speed: self-denial-of-service from blocking your own infrastructure, outages from disabling service accounts, and attacker-triggered blocking from spoofed sources. The controls are high-fidelity rule binding, allowlists, rollback timeouts, and human approval for irreversible actions. Naming the failure modes before the controls is what interviewers listen for.",
        f"{WAZUH} §1 + §11")
    qa_cards(s, [
        ("Decoder vs rule — what's the difference?",
         "A decoder turns a raw log line into named fields; a rule is a condition over those fields assigning a level. Debug decoder first — unextracted fields are invisible."),
        ("Risks of active response?",
         "A wrong rule becomes a wrong action at machine speed: self-DoS, service-account outages, attacker-triggered blocking. Controls: high-fidelity binding, allowlists, rollback timeouts, human approval for irreversible actions."),
    ])

    # 22 — Night Shift as your interview answer
    s = T.content_slide(prs, "Night Shift as your interview answer", SHORT, nxt(), TOTAL,
        "This is the answer to practise until it is automatic: walk me through triaging a brute-force-success alert. Use the canonical Night Shift facts, identical in all four platform guides. At 02:14 the U1 detection fires: fourteen failed logons for svc-backup from 203.0.113.9, then a success at 02:13 on SRV-BACKUP01. Confirm the success is anomalous — that account normally logs on only from the backup VLAN. Pivot user to host to process: LSASS access at 02:16, shadow-copy deletion at 02:17. Scope the source IP across the estate and history; U3 egress fires at 02:19. Contain proportionately, then close with root cause and a tuning ticket. Five steps, named evidence, real times.",
        f"{SECOPS} §12")
    T._text(s, T.MARGIN, T.CONTENT_Y + 0.05, T.CONTENT_W, 0.45,
            "Canonical facts: 203.0.113.9 → svc-backup on SRV-BACKUP01 · U1 02:14 · LSASS 02:16 · U2 02:17 · U3 02:19",
            size=17, color=T.ACCENT, bold=True)
    T.numbered_steps(s, [
        ("Confirm the success is real and anomalous", "14 failures then success 02:13; svc-backup normally only from the backup VLAN."),
        ("Pivot user → host → process", "SRV-BACKUP01 timeline: LSASS access 02:16, then U2 shadow-copy deletion 02:17."),
        ("Scope the source IP across estate and history", "retrohunt 203.0.113.9 estate-wide; U3 egress 02:19 to a TI-listed destination."),
        ("Contain proportionately", "approval-gated isolation, disable svc-backup, block IP and domain with expiry."),
        ("Close with root cause + tuning ticket", "internet-exposed RDP, weak service password; new contributor rule proposed."),
    ], y=T.CONTENT_Y + 0.75)

    # 23 — Five live scenarios
    s = T.content_slide(prs, "Practise five live scenarios", SHORT, nxt(), TOTAL,
        "The practical round is won here. The playbook gives five scenarios, each worked the same way: read the alert, validate, scope, correlate, decide with confidence, write the ticket. A compromised account after password spraying. A phishing email that becomes a business-email-compromise attempt, where one of fourteen recipients entered credentials. Impossible travel where MFA passed and a mailbox forwarding rule gives the game away. A ransomware precursor with shadow-copy deletion. And a public storage bucket where the investigation matters more than the fix. Do these with a timer: a calm answer in five minutes beats a perfect answer in twenty. Technique IDs on this slide follow the repo's ATT&CK v20 pin.",
        f"{PB05} §How to work a scenario")
    T.card_grid(s, [
        ("1 · Compromised account", "Spraying → success → encoded PowerShell + scheduled task. Wrong move: block the IP, close, leave persistence in place."),
        ("2 · Phishing → BEC", "SPF/DKIM/DMARC all fail; 14 recipients, 1 entered credentials. Wrong move: delete from the reporter's mailbox only."),
        ("3 · Impossible travel", "MFA passed, then a mailbox forwarding rule appears. Wrong move: “MFA passed, so it must be the user.”"),
        ("4 · Ransomware precursor", "vssadmin delete shadows + mass file changes. Wrong move: investigate quietly while encryption spreads."),
        ("5 · Public storage bucket", "Container turned public; downloads within minutes. Wrong move: fix the setting, never check what was taken."),
    ], cols=3, y=T.CONTENT_Y + 0.2, h=2.0)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.6, T.CONTENT_W, 0.8,
            "Practise with a timer — a calm answer in 5 minutes beats a perfect answer in 20. Technique IDs follow the repo's ATT&CK v20 pin.",
            size=17.5, color=T.MUTED)

    # 24 — 30-day plan
    s = T.content_slide(prs, "30-day plan", SHORT, nxt(), TOTAL,
        "The plan runs on free tools only, and every week ends with one true story you can tell in an interview. Week one: foundations and a working lab — Wazuh collecting from a Windows VM with Sysmon and a Linux VM. Week two: logs and queries, ending with five queries you can explain, including their false positives. Week three: attack, detect, investigate — three Atomic Red Team tests, three written tickets with timelines and verdicts. Week four: cloud identity, timed scenarios, and polish — STAR stories and a mock interview. The checkpoint that matters: you can answer any question aloud in under two minutes, with a named log source and a verdict.",
        f"{PB07} §Week 1 — Foundations and the lab")
    T.chevrons(s, ["Wk 1 · Foundations + lab", "Wk 2 · Logs + queries",
                   "Wk 3 · Attack, detect, investigate", "Wk 4 · Cloud, scenarios, polish"],
               y=T.CONTENT_Y + 0.35, active=2, alt="The four weeks of the 30-day prep plan")
    T.card_grid(s, [
        ("Week 1 story", "“I built a two-machine Wazuh + Sysmon lab — the agent install failed twice before I found the cause.”"),
        ("Week 2 story", "“I wrote a query finding a successful logon after failures from the same IP, tested on my own logons.”"),
        ("Week 3 story", "“I ran an Atomic Red Team test, found it in Sysmon 1 and 4698, wrote the ticket, tuned out my backup script.”"),
        ("Week 4 story", "“I investigated an impossible-travel pattern and learned an MFA pass does not clear it — here is how I checked.”"),
    ], cols=2, y=T.CONTENT_Y + 1.8, h=1.6)

    # 25 — Your lab, for free
    s = T.content_slide(prs, "Your lab, for free", SHORT, nxt(), TOTAL,
        "The whole plan runs on free tools, and the sizing numbers on this slide come from the playbook's free-tools table. Wazuh's quickstart needs four virtual CPUs, eight gigabytes of RAM, and fifty gigabytes of disk for up to twenty-five agents. Splunk Free indexes five hundred megabytes a day with no alerting and a single user — good for learning SPL, not a working SIEM. Both figures carry a verify-current badge because vendor limits drift. Atomic Red Team offers over twelve hundred small attack tests mapped to MITRE ATT&CK; run them only on your own lab virtual machines, on an isolated network, and snapshot first so you can roll back. This repo's Wazuh test fixtures let you replay the U1 to U3 detections immediately.",
        f"{PB07} §The free tools")
    T.metric_cards(s, [
        ("4 · 8 · 50", "Wazuh quickstart", "vCPU · GB RAM · GB disk"),
        ("≤25", "agents on that sizing", "single-node quickstart"),
        ("500 MB/day", "Splunk Free indexing", "no alerting · single user"),
        ("1,200+", "Atomic Red Team tests", "own VMs · snapshot first"),
    ], y=T.CONTENT_Y + 0.35, h=2.2)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 2.75)
    T.bullets(s, [
        ("Sysmon on the Windows VM: ", "detailed process and network evidence — an evidence source, not a SIEM."),
        ("This repo's tests/wazuh/ fixtures: ", "replay the U1–U3 sample logs through wazuh-logtest and watch the rules fire."),
        ("Lab safety, always: ", "isolated network, machines you own, snapshots before any attack simulation."),
    ], y=T.CONTENT_Y + 3.3, size=17.5, gap=7)

    # 26 — Portfolio and CV
    s = T.content_slide(prs, "Portfolio and CV", SHORT, nxt(), TOTAL,
        "Your portfolio is where the honest scope becomes visible. Three good write-ups beat thirty empty repositories: one short write-up per investigation, with the timeline, the evidence, and the verdict. Publish your five queries with a note on what each finds and its false positives. Describe the lab specifically — what you built, what tools, what you investigated — and name two tools you can discuss for ten minutes. On the other side: never publish credentials, real employer logs, or real incident data. Do not claim work experience, certifications, or tools you did not actually do, and do not copy a keyword-stuffed CV template. Interviewers test the list; honest framing survives the test.",
        f"{PB07} §Resume and portfolio checklist")
    two_col(s, "Portfolio that proves skill", [
        "3 good write-ups beat 30 empty repos — timeline, evidence, verdict",
        "Your 5 queries, each with its false positives noted",
        "The lab described specifically: tools, investigations, written tickets",
        "Two tools in depth, framed plainly as home-lab work",
    ], "Never do this", [
        "Publish real incident, employer or customer data — or credentials",
        "Claim work, certifications or tools you didn't actually do",
        "Keyword-stuff the CV — now read as a red flag",
        "Describe lab work as employment",
    ])

    # 27 — Closing
    s = T.content_slide(prs, "Closing: where to go next", SHORT, nxt(), TOTAL,
        "You now have the full loop: how hiring works, the triage method, the cross-platform vocabulary, five timed scenarios, and a thirty-day plan that produces one true story per week. The learning path behind this deck runs five phases: foundations, data plumbing, detection craft, the rule packs, then Sigma conversions and interview practice. Work the phases in order and do the practice step after each one. Both repositories are MIT-licensed and open to contribution — pick a good first issue; the ten-minute path is in CONTRIBUTING.md. And keep the honest scope in view: this builds demonstrable skill. It does not promise a job. The proof you build is yours.",
        f"guides/start-here.md §The path at a glance + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — guides/start-here.md is the learning path. Licence: MIT."),
        ("Go deeper", "Learning path, 5 phases: foundations → data plumbing → detection craft → 137 rule-pack detections → Sigma + interview practice."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. Lab write-ups and corrections both count."),
        ("Interview angle", "“Walk me through triaging a brute-force-success alert.” Practise Night Shift aloud — with the times."),
    ], cols=4, h=3.2)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.75, T.CONTENT_W, 1.1,
            "Sister repo: github.com/Mitigating-attack/soc-interview-playbook\nDeck map: 00 Overview · 01 SecOps · 02 SecOps SOAR · 03 QRadar · 04 FortiSIEM · 05 Wazuh · 06 Detection Engineering · 07 Career & Interview Prep\nHonest scope, restated: this builds demonstrable skill; it does not promise a job.",
            size=16.5, color=T.MUTED, line_spacing=1.25)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
