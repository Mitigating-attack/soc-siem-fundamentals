"""Deck 06 — The Detection Is the Idea: One Rule, Five Dialects.

Outline: presentations/DESIGN.md §2 (Deck 06, 30 slides; slides 5-11
are the Concepts, with examples expansion). Code is pulled
from the guides / Sigma file at build time (extract.py); speaker notes
end with the source file + section. Validation labels follow DESIGN §6
note 7; the U2 coverage matrix follows DESIGN §6 note 5 exactly.
"""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
import theme as T
import extract as X

SHORT = "06 · Detection Engineering"
TOTAL = 30
SECOPS = "guides/siem-platforms/google-secops.md"
QRADAR = "guides/siem-platforms/ibm-qradar.md"
FORTI = "guides/siem-platforms/fortisiem.md"
WAZUH = "guides/siem-platforms/wazuh.md"
COMMON = "guides/siem-platforms/00-common-concepts.md"
SIGMA_README = "sigma/README.md"
SIGMA_YML = "sigma/windows/win_brute_force_logon_succeeded.yml"
WIN_RULES = "rules/windows.md"
GUIDE07 = "guides/07-detection-rules-explained.md"
TESTS_README = "tests/wazuh/README.md"


def clean(cell):
    return cell.replace("**", "").replace("`", "").strip()


def divider(prs, n, tag, title, learn, notes, source):
    """Section divider built on content_slide (footer + title placeholder kept)."""
    s = T.content_slide(prs, title, SHORT, n, TOTAL, notes, source)
    T._text(s, T.W - T.MARGIN - 4.2, T.CONTENT_Y + 0.4, 4.2, 2.2, tag, size=110, color=T.SURFACE_ALT,
            bold=True, align=PP_ALIGN.RIGHT)
    T._text(s, T.MARGIN, T.CONTENT_Y + 1.5, 8.0, 0.5, f"SHARED DETECTION {tag}", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN, T.CONTENT_Y + 2.1, 8.2, 1.2, learn, size=21, line_spacing=1.2)
    return s


def code_slide(prs, title, n, notes, source, label, code, annotations, validation, purpose=None):
    """Full-width code panel (≤18 lines) + annotation strip + validation chip line."""
    s = T.content_slide(prs, title, SHORT, n, TOTAL, notes, source, purpose=purpose)
    lines = code.strip("\n").split("\n")
    assert len(lines) <= 18, f"{title}: code panel {len(lines)} lines > 18"
    T.code_panel(s, label, code, T.MARGIN, T.CONTENT_Y + 0.05, T.CONTENT_W, 4.55, size=12)
    w = (T.CONTENT_W - 0.6) / 3
    for i, ann in enumerate(annotations[:3]):
        x = T.MARGIN + i * (w + 0.3)
        T._text(s, x, T.CONTENT_Y + 4.74, w, 0.45, ann, size=13.5, line_spacing=1.1)
    T._text(s, T.MARGIN, T.CONTENT_Y + 5.2, T.CONTENT_W, 0.3, validation, size=13, color=T.MUTED)
    return s


def sigma_excerpts():
    """Read the Sigma correlation file at build time; return two verbatim excerpts."""
    text = (X.ROOT / SIGMA_YML).read_text()
    docs = text.split("\n---\n")
    assert len(docs) == 4, f"expected 4 Sigma documents, got {len(docs)}"
    burst = next(d for d in docs if "name: brute_force_failures" in d)
    final = next(d for d in docs if "temporal_ordered" in d)

    def take(doc, start_marker, end_marker):
        lines = doc.split("\n")
        a = next(i for i, ln in enumerate(lines) if start_marker in ln)
        b = next(i for i, ln in enumerate(lines) if end_marker in ln)
        return lines[a:b + 1]

    panel_a = ["# … base rules failed_logon / successful_logon",
               "name: brute_force_failures"] + take(burst, "correlation:", "gte: 10")
    title_line = next(ln for ln in final.split("\n") if ln.startswith("title:"))
    panel_b = [title_line] + take(final, "correlation:", "gte: 2") + ["level: high"]
    return "\n".join(panel_a), "\n".join(panel_b)


def sigma_base_excerpt():
    """Read the U1 Sigma file at build time; return the failed_logon base rule, trimmed."""
    text = (X.ROOT / SIGMA_YML).read_text()
    doc = next(d for d in text.split("\n---\n") if "name: failed_logon" in d)
    keep = []
    for ln in doc.split("\n"):
        stripped = ln.strip()
        if stripped.startswith(("id:", "author:", "date:", "references:", "- https://", "description:")):
            continue
        keep.append(ln)
    out = "\n".join(keep).strip("\n")
    assert len(out.split("\n")) <= 18, "Sigma base excerpt over 18 lines"
    return out


def yaral_u1():
    """YARA-L U1 from SecOps §5.6: meta block elided, outcome kept to its key line."""
    code = X.first_code(SECOPS, "5.6 Worked example U1")
    lines = [ln for ln in code.strip("\n").split("\n")]
    out = []
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.strip() == "meta:":
            out.append("  meta: … // see guide §5.6")
            i += 1
            while i < len(lines) and lines[i].strip() != "events:":
                i += 1
            continue
        if ln.strip() == "outcome:":
            out.append("  outcome:")
            i += 1
            while i < len(lines) and lines[i].strip() != "condition:":
                if "$failed_count" in lines[i]:
                    out.append(lines[i])
                i += 1
            # $source_ips line elided (see guide §5.6)
            continue
        if ln.strip() == "":
            i += 1
            continue
        out.append(ln)
        i += 1
    return "\n".join(out)


def wazuh_u1():
    """Wazuh U1 rules 100102+100103 from §5; descriptions elided, dedented."""
    code = X.first_code(WAZUH, "U1 — Brute force")
    lines = code.strip("\n").split("\n")
    a = next(i for i, ln in enumerate(lines) if "Step 2" in ln)
    body = lines[a:-1]  # drop closing </group>
    out = []
    for ln in body:
        if not ln.strip() or "<!-- Step" in ln:
            continue
        ln = ln[2:] if ln.startswith("  ") else ln
        if "<description>" in ln:
            ln = ln.split("<description>")[0] + "<description>…</description>"
        out.append(ln)
    return "\n".join(out)


def forti_u1_xml():
    """FortiSIEM U1 illustrative XML, attribute-split for the panel (tokens unchanged)."""
    code = X.first_code(FORTI, "U1. Brute force")
    code = code.replace(' eventTypeGroup=', '\n    eventTypeGroup=')
    code = code.replace(' groupBy=', '\n    groupBy=')
    code = code.replace(' aggregate=', '\n    aggregate=')
    code = code.replace(' type="FOLLOWED_BY"', '\n    type="FOLLOWED_BY"')
    return code.strip("\n")


def build(prs):
    n = 0
    def nxt():
        nonlocal n; n += 1; return n

    # 1 — Title
    T.title_slide(prs, "06", "The Detection Is the Idea: One Rule, Five Dialects",
                  "Translating one detection across Sigma, YARA-L, QRadar, FortiSIEM and Wazuh",
                  "Welcome to the detection-engineering deck. You will translate one detection across five dialects — Sigma, YARA-L, QRadar, FortiSIEM and Wazuh — and see exactly where each dialect bends. Three shared detections carry the deck: U1, brute force followed by success; U2, shadow-copy deletion; and U3, a threat-intel indicator match. Technique IDs pin ATT&CK v20, the version this repo uses throughout. Every code block is pulled from the guides at build time, and every validation label is stated honestly, including what was never console-tested.",
                  f"{WIN_RULES} §1 + {SIGMA_README} (What's here)")
    n = 1

    # 2 — Translate by intent
    s = T.content_slide(prs, "Translate by intent, not syntax", SHORT, nxt(), TOTAL,
        "For each rule, write five things in platform-neutral form before touching any dialect: the behaviour you are detecting, the entities it binds, the window, the threshold, and the exclusions. Our rule packs are already written in that neutral form, which is why the same detection can be expressed five ways. Syntax-first translation copies one tool's accidents into another; intent-first translation exposes where a dialect genuinely cannot say what you mean — and that gap, stated honestly, is more valuable than a query that merely looks equivalent.",
        f"{SECOPS} §15")
    T.numbered_steps(s, [
        ("Behaviour", "what attacker action, in plain words — e.g. many failed logons, then a success."),
        ("Entities", "the keys that must match — account, source, host — and which side each lives on."),
        ("Window", "the time box the behaviour must fit inside, and what ordering it implies."),
        ("Threshold", "the count that separates attack from noise, with its tuning direction."),
        ("Exclusions", "known-benign identities, owned and expiring — never “disable the rule”."),
    ])
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.5, T.CONTENT_W, 0.5,
            "Then express it in the dialect. ATT&CK IDs in this deck pin ATT&CK v20.",
            size=17, color=T.MUTED)

    # 3 — How content flows in this repo
    s = T.content_slide(prs, "How content flows in this repo", SHORT, nxt(), TOTAL,
        "Content flows in one direction. The rule packs under rules/ explain one hundred thirty-seven detections across ten packs — the ideas, with false positives and tuning notes. The Sigma folder converts twenty of them into machine-readable form, checked clean. The dialect packs translate ideas into forty-four platform implementations — YARA-L fourteen, QRadar ten, FortiSIEM ten, Wazuh ten — counted separately because translations are not new detections. Wazuh fixtures under tests/ prove the XML against sample logs. And RULES_INDEX gives every rule a stable, citable ID such as SOC-WIN-007 that never changes when titles are edited.",
        "RULES_INDEX.md (header) + " + f"{SIGMA_README} (What's here)")
    T.flow(s, ["rules/*.md\n137 explained", "sigma/\n20 files", "Dialect packs\n44 implementations", "tests/wazuh/\nfixtures", "RULES_INDEX.md\nstable IDs"],
           y=T.CONTENT_Y + 0.9, alt="Repository content flow")
    T.metric_cards(s, [
        ("137", "explained detections", "10 platform-neutral packs"),
        ("44", "platform implementations", "YARA-L 14 · QRadar 10 · FortiSIEM 10 · Wazuh 10"),
        ("20", "Sigma files", "sigma check: 0 errors, 0 issues"),
    ], y=T.CONTENT_Y + 2.9, h=1.9)

    # 4 — Five dialects at a glance
    s = T.content_slide(prs, "Five dialects at a glance", SHORT, nxt(), TOTAL,
        "Five dialects, five shapes. Sigma is vendor-neutral YAML with correlation document types, converted by backends and checked with sigma check. YARA-L 2.0 is a multi-event rule language over UDM, tested in the rule editor and by retrohunt. QRadar pairs CRE tests and building blocks for real-time offenses with AQL for search. FortiSIEM builds GUI subpatterns — filter, aggregation, group-by, window — joined by operators like FOLLOWED_BY. Wazuh chains XML rules with if_sid, frequency counting and CDB lists, tested with wazuh-logtest. Same lifecycle in every tool; only the buttons differ.",
        f"{SIGMA_README} (How Sigma conversion works) + {COMMON} §C")
    T.table(s, ["Dialect", "Style", "Correlation primitive", "Test tool"], [
        ["Sigma", "YAML, vendor-neutral; base rules + correlation documents", "event_count · value_count · temporal_ordered", "sigma check, then backend convert"],
        ["YARA-L 2.0 (SecOps)", "Multi-event rules over UDM nouns", "Placeholders + match window + outcome aggregations", "Rule editor test run, retrohunt"],
        ["QRadar CRE + AQL", "Tests + responses; building blocks as vocabulary", "Threshold + sequence tests; offense indexing", "Rule test (historical search)"],
        ["FortiSIEM", "GUI subpatterns → incidents; CMDB-enriched", "Subpattern aggregation + FOLLOWED_BY on group-by", "Rule test / Incident Explorer"],
        ["Wazuh XML", "Decoders + chained rules, level-scored", "frequency/timeframe + if_matched_sid + same_field", "wazuh-logtest + fixtures"],
    ], col_widths=[1.35, 2.2, 2.2, 1.7], font=14, alt="Five detection dialects compared")

    # 5–11 — Concepts, with examples (expansion)
    s = T.content_slide(prs, "Concepts: parsing and normalization come first", SHORT, nxt(), TOTAL,
        "Two definitions carry every detection in this deck. Parsing cuts raw log text into named fields: this value is the account, that value is the source address. Normalization then maps each vendor's field names and values into one common model, so a rule can say user, source IP and result without caring which product emitted the event. The example is one failed Windows logon: EventID 4625, account svc-backup, source 203.0.113.9. A detection tests fields, not raw text, so if parsing drops the source address or normalization maps the wrong address into it, U1 cannot join the failure burst to the success. A rule is only as good as its fields. House rules from the guides: parsing before normalization, preserve the raw event, and map semantics, not names — the actor's IP, not any IP in the log.",
        f"{COMMON} §B + {GUIDE07} §Rule anatomy")
    T.card_grid(s, [
        ("Parsing",
         "Cut the text into fields. Raw 4625 record → named fields:\nEventID = 4625\nTargetUserName = svc-backup\nIpAddress = 203.0.113.9\nStatus = 0xC000006A (bad password) vs 0xC0000064 (no such user — in a burst, username enumeration)\n\nWhy it exists: you cannot count, join or threshold text you have not cut into fields."),
        ("Normalization",
         "One model for every vendor. Vendor fields → common idea:\nuser = svc-backup\nsrc_ip = 203.0.113.9\nresult = fail\n(UDM: target.user.userid, principal.ip, security_result.action = BLOCK.)\n\nWhy it exists: one rule per behaviour, not one per vendor."),
        ("Why detections depend",
         "U1 joins failures to a success on account + source. Drop or mis-map IpAddress and the join silently fails — no error, no alert.\n\nWhy it matters: a rule is only as good as its fields; a parser that mis-maps fires on the wrong entity."),
    ], cols=3, h=4.0)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 0.6,
            "House rules: parsing before normalization · preserve the raw event · map semantics, not names (the actor's IP, not “an IP in the log”).",
            size=17, color=T.MUTED)

    ssh_line = (X.ROOT / "tests/wazuh/u1-ssh-brute-force.log").read_text().splitlines()[0]
    s = T.content_slide(prs, "Same attack, two log formats", SHORT, nxt(), TOTAL,
        "The same brute-force behaviour arrives in two shapes. Windows writes a structured 4625 event with named fields for the account and the source address. Linux sshd writes one text line: Failed password for svc-backup from 203.0.113.9 — the fixture line shown on this slide, read from the repository at build time. Parsing cuts both into fields; normalization maps both to the same idea: user svc-backup, source IP 203.0.113.9, result fail. Only then does one detection survive the format change. A rule written against the literal Windows event ID alone dies on Linux; a rule written against the normalized fields works on both. In Wazuh the sshd decoder populates the static srcip and user fields, which is why the SSH variant can use same_srcip where Windows needs same_field.",
        f"{COMMON} §B + {WAZUH} §5 U1 (SSH variant)")
    T.table(s, ["Fact", "Windows 4625", "Linux sshd", "Normalized idea"], [
        ["Account", "TargetUserName = svc-backup", "“for svc-backup” in the line", "user = svc-backup"],
        ["Source IP", "IpAddress = 203.0.113.9", "“from 203.0.113.9” in the line", "src_ip = 203.0.113.9"],
        ["Result", "EventID 4625 (logon failure)", "“Failed password”", "result = fail"],
        ["Host", "Computer = SRV-BACKUP01", "linux-srv01 (fixture host)", "host = the machine logged on to (target), not the attacker"],
    ], col_widths=[1.0, 2.0, 2.1, 1.9], font=14.5, row_h=0.72,
        alt="Windows 4625 fields versus a Linux sshd line for the same brute-force behaviour, normalized to one idea")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 0.4,
            f"sshd fixture line: {ssh_line}",
            size=11.5, color=T.MUTED, font=T.CODE_FONT)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.3, T.CONTENT_W, 0.8,
            "Why it matters: a detection on user + src_ip + result survives the format change only after normalization; a detection on “4625” alone does not.",
            size=17.5)

    s = T.content_slide(prs, "Sigma anatomy, annotated", SHORT, nxt(), TOTAL,
        "Read one real Sigma rule top to bottom — this is the failed_logon base rule from the repository's U1 Sigma file, read at build time with identifiers and dates trimmed. Logsource says where to look: Windows Security events. The detection selection says what matches: EventID 4625. The condition says how selections combine; here the single selection is the whole logic. Level informational is honest: one failed logon alone is not alert-worthy. The tags pin the technique, attack dot t1110 dot 001, under the repo's ATT&CK v20 pin. Base rules like this are vocabulary; the correlation documents you will see in U1 turn counts and ordering into the actual detection.",
        f"{SIGMA_YML} + {SIGMA_README} §Correlation rules")
    T.code_panel(s, "Sigma YAML · failed_logon base rule (trimmed)", sigma_base_excerpt(),
                 T.MARGIN, T.CONTENT_Y + 0.05, 6.7, 4.1, size=12.5)
    T._box(s, T.MARGIN + 7.0, T.CONTENT_Y + 0.05, T.CONTENT_W - 7.0, 4.1, radius=0.05)
    T._text(s, T.MARGIN + 7.3, T.CONTENT_Y + 0.25, T.CONTENT_W - 7.6, 0.45, "Anatomy", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN + 7.3, T.CONTENT_Y + 0.8, T.CONTENT_W - 7.55, 3.2, [
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("logsource: ", {"bold": True}), ("product windows, service security — where to look.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("detection / selection: ", {"bold": True}), ("EventID 4625 — what matches.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("condition: ", {"bold": True}), ("selection — how selections combine.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("level: ", {"bold": True}), ("informational — one failure alone is not an alert.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("tags: ", {"bold": True}), ("attack.t1110.001 — technique, ATT&CK v20 pin.", {})],
    ], size=15.5, space_after=9, line_spacing=1.12)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.35, T.CONTENT_W, 0.7,
            "Why it matters: base rules are vocabulary. Sigma does correlation in separate documents: one counts failures, the next requires a success after them. Those two together are U1.",
            size=17.5)

    s = T.content_slide(prs, "Correlation keys: what joins events", SHORT, nxt(), TOTAL,
        "A correlation key is the field events must share before they count as one story. Choose the key and you choose the attack you can see. Join on the user, with the source held equal, and fourteen failures for svc-backup followed by a success is password guessing against one account — that is U1. The dialects split here: SecOps U1 keys on the user only, so guessing from many addresses still counts, while Sigma, QRadar, FortiSIEM and Wazuh key on user plus source; FortiSIEM drops the source key for a separate distributed-guessing rule. Join on the source IP instead and count distinct users, and one address trying ten different accounts before a success is password spraying — the SecOps guide's spray variant, which requires ten or more distinct users plus a later success from the same IP. The wrong key misses the attack: join only on user and a spray that tries each account twice never reaches any threshold; join only on host and unrelated users behind a shared jump host merge into a false story.",
        f"{SECOPS} §5.6 (Spray variant) + {GUIDE07} §Rule types")
    T.card_grid(s, [
        ("Join on user (+ source) — guessing",
         "Key: user = svc-backup, src_ip = 203.0.113.9.\n14 failures 02:10–02:13 → success 02:13.\nCatches: one account guessed until it works (U1, T1110.001).\nDialects differ: SecOps user only; others user + source."),
        ("Join on src_ip — spraying",
         "Key: src_ip = 203.0.113.9; count distinct users.\n≥10 distinct users, then a success from the same IP.\nCatches: one source trying many accounts a few times each."),
    ], cols=2, h=2.2)
    T.bullets(s, [
        ("Wrong key, missed attack: ", "user-only joins never see a spray that tries each account twice."),
        ("Wrong key, false story: ", "host-only joins merge unrelated users behind a shared jump host."),
        ("Context as a condition: ", "FortiSIEM post-incident variant — backup-service account from a non-backup host → Critical on first event. Enrichment replaced a threshold."),
    ], y=T.CONTENT_Y + 2.75, size=17, gap=6)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.5,
            "Why it matters: which field you group by decides which attack you can see — state the key in the neutral spec before writing any dialect.",
            size=17.5, color=T.MUTED)

    s = T.content_slide(prs, "Tuning math, worked", SHORT, nxt(), TOTAL,
        "Precision is the share of a rule's alerts that were real: true positives divided by all alerts. Recall is the other side: real attacks that alerted, divided by real attacks. Worked example: a noisy logon rule fires thirty-eight alerts a week and three are real, so precision is three over thirty-eight, about eight percent — analysts learn to ignore it. Tune in the guide's order: tighten the logic first, requiring a success after the failures; then a structured exclusion scoped to the narrowest attribute — jump-host addresses, or svc-backup only when the source is the backup VLAN — with an owner and an expiry, never the account itself, because Night Shift attacks svc-backup from outside; then raise the threshold carefully; then narrow scope. In this worked example the result is four alerts a week, three real, precision seventy-five percent. Over-tuning has a price: raise the threshold to fifteen and Night Shift's fourteen failures are missed — recall for this scenario drops from one of one to zero of one. You cannot count unseen attacks, so measure recall with known positives — benign triggers, fixtures, Night Shift replays — and after every tuning change, the known positive must still fire.",
        f"{GUIDE07} §False positives and tuning + {SECOPS} §5.5")
    T.metric_cards(s, [
        ("38 / week", "alerts before tuning", "worked example"),
        ("≈8%", "precision: 3 ÷ 38", "3 real of 38 alerts"),
        ("4 / week", "alerts after tuning", "3 real · precision 75%, worked example"),
    ], y=T.CONTENT_Y + 0.15, h=1.85)
    T.numbered_steps(s, [
        ("Tighten logic", "require the success after the failures — context, not just counts."),
        ("Exclude by identity", "narrowest attribute: jump-host IPs, or svc-backup from the backup VLAN only; owner + expiry."),
        ("Raise threshold", "from data — 10 → 12 here; then narrow scope with labels."),
        ("Check recall", "real attacks that alerted ÷ real attacks. Prove it: the known positive must still fire."),
    ], y=T.CONTENT_Y + 2.25)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.75, T.CONTENT_W, 0.5,
            "Cost of over-tuning: threshold 15 → Night Shift's 14 failures missed; recall 1/1 → 0/1.",
            size=16.5, color=T.CAUTION)

    s = T.content_slide(prs, "Test-driven detection", SHORT, nxt(), TOTAL,
        "Test-driven detection means the expected result is written before the rule is trusted. The positive fixture: twelve failed logons for svc-backup from 203.0.113.9 in four minutes, then one success, must produce exactly one detection with failed_count twelve and risk eighty — the SecOps guide's U1 sample. The negative fixtures matter just as much, and each tests one condition: nine failures followed by a success must produce no detection, because nine is below the threshold of ten; twelve failures with no success must produce no U1 detection, because the sequence is missing. A single nine-failures-no-success case would pass even if the threshold regressed to nine. The Wazuh fixtures in this repository replay the same idea through logtest: ten 4625 events then a 4624, with the expected rule and level per line. A rule that has never fired on a known positive is untested, however clean its syntax looks.",
        f"{SECOPS} §5.5–§5.6 + {TESTS_README}")
    T.table(s, ["Fixture", "Input", "Expected output"], [
        ["Positive (U1 sample)", "12× 4625 svc-backup, 203.0.113.9, 4 min → 1× 4624", "Exactly 1 detection · failed_count = 12 · risk 80"],
        ["Negative A (threshold)", "9× 4625 → 1× 4624", "No detection — 9 < 10, even with a success"],
        ["Negative B (sequence)", "12× 4625, no success", "No U1 detection — count met, sequence missing"],
        ["Wazuh replay", "10× 4625 → 4624 (tests/wazuh/ fixture)", "Failures 1–9 level 5 · 10th level 10 · success level 14"],
    ], col_widths=[1.5, 2.4, 2.4], font=15, row_h=0.78,
        alt="Positive, negative and Wazuh replay fixtures with expected outputs")
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.9, T.CONTENT_W, 1.0,
            "Why it matters: “A rule that has never fired on a known positive is untested.” The boundary fixtures guard the threshold and the sequence against regressions.",
            size=18, line_spacing=1.2)

    s = T.content_slide(prs, "Coverage mapping, honestly", SHORT, nxt(), TOTAL,
        "Coverage mapping is honest only when each technique row names its data source, its rule, and whether the rule was actually tested. T1110.001, password guessing, is U1 on Windows 4625 and 4624 data — but tested means different things per dialect: the Wazuh version has logtest fixtures, while the SecOps, QRadar, FortiSIEM and Sigma versions are syntax-reviewed only, so by this deck's own rule that is documented coverage, not deployed. T1490, inhibit system recovery, is U2 on process command lines, tested by running the deletion command on a disposable machine. T1071.004 is the SecOps U3 domain match; a narrative walkthrough is not a benign-trigger test, so it stays partial until a test domain is seeded into the indicator context — and the IP-based U3 variants in QRadar, FortiSIEM and Wazuh map to T1071 or T1071.001, because their data source is flow, not DNS. And one honest gap: T1110.004, credential stuffing, is not claimed by U1 — guessing one account is not stuffing leaked pairs. Documented is what the repo says we can detect; deployed is what is running and has passed a test. The gap is the to-do list, and every ID here pins ATT&CK v20.",
        f"{COMMON} §D")
    T.table(s, ["Technique (ATT&CK v20)", "Data source", "Rule", "Tested?"], [
        ["T1110.001 Password Guessing", "Windows 4625 → 4624", "U1, five dialects", "Wazuh: logtest fixtures ✓ · others syntax-reviewed only → documented, not deployed"],
        ["T1490 Inhibit System Recovery", "Process command line (Sysmon 1 / 4688)", "U2 shadow-copy deletion", "✓ benign trigger, disposable VM"],
        ["T1071.004 DNS (C2)", "DNS query → TI domain (→ 203.0.113.66)", "U3, SecOps entity join (IP variants in QRadar/FortiSIEM/Wazuh = T1071/.001, flow data)", "◐ walkthrough only — needs a benign trigger"],
        ["T1110.004 Credential Stuffing", "— no U1–U3 data claim", "— not claimed by U1", "✗ honest gap"],
    ], col_widths=[1.9, 2.0, 1.7, 1.7], font=14.5, row_h=0.78,
        alt="ATT&CK coverage mini-table with data source, rule and tested status, including one honest gap")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.5, T.CONTENT_W, 0.7,
            "Documented = what the repo says we can detect. Deployed = what is running and has passed a test. The gap is your to-do list.",
            size=16.5, line_spacing=1.2)

    # 12 — Divider U1
    divider(prs, nxt(), "U1", "U1: Brute force → success (T1110.001)",
            "One neutral spec, five spellings: at least ten failed logons for one account from one source, then a success, within ten minutes.",
            "U1 is Windows pack rule one: brute-force logon that succeeded, ATT&CK T1110.001, password guessing. The success is what separates an attack from a forgotten password, which is why every dialect must express two facts and their order: a burst of failures, then a success for the same account from the same source. Watch how each dialect binds the correlation key — a placeholder, a sequence test, a group-by, a same_field constraint, a Sigma group-by — because that binding is where translations quietly break.",
            f"{WIN_RULES} §1")

    # 13 — U1 neutral spec
    s = T.content_slide(prs, "U1, the neutral spec", SHORT, nxt(), TOTAL,
        "The neutral spec first, from the Windows pack. Behaviour: many failed logons for one account, followed by a successful logon from the same source address. Data: Windows Security event 4625 for failures, then 4624 for the success, same username and same source IP. Threshold and window: ten or more failures, success within ten minutes. False positives: a user mistyping repeatedly then remembering the password, and a helpdesk technician testing a reset — check whether the success came from the user's usual device and location. Every dialect on the next five slides implements exactly this spec.",
        f"{WIN_RULES} §1")
    T.card_grid(s, [
        ("Behaviour", "Many failed logons for one account, followed by a successful logon from the same source. The success separates attack from forgotten password."),
        ("Entities & data", "Windows Security 4625 (failed) → 4624 (succeeded); same username, same source IP."),
        ("Threshold & window", "≥10 failures, then a success, within 10 minutes. ATT&CK v20: T1110.001."),
        ("False positives", "Repeated mistyping then success; helpdesk reset tests; stale saved credentials. Check the success source against the user's usual device."),
    ], cols=2, h=2.3)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.4,
            "Stable ID: SOC-WIN-001 (RULES_INDEX.md). Five dialects follow — same spec, different spelling.",
            size=16, color=T.MUTED)

    # 14 — U1 in Sigma
    panel_a, panel_b = sigma_excerpts()
    s = T.content_slide(prs, "U1 in Sigma", SHORT, nxt(), TOTAL,
        "Sigma expresses U1 as a multi-document correlation file, read here verbatim from the repository. Two base rules match single events: failed_logon for 4625 and successful_logon for 4624. An intermediate event_count correlation, brute_force_failures, counts ten or more failures grouped by TargetUserName and IpAddress over ten minutes. The final temporal_ordered document requires that burst, then a success, under the same group-by. Note what Sigma does not do: it names standard fields, so a backend pipeline must map them to your SIEM's fields before the converted query can alert.",
        f"{SIGMA_YML} + {SIGMA_README} §Correlation rules")
    pw = (T.CONTENT_W - 0.3) / 2
    for code in (panel_a, panel_b):
        assert len(code.split("\n")) <= 18
    T.code_panel(s, "Sigma YAML · event_count burst (1/2)", panel_a,
                 T.MARGIN, T.CONTENT_Y + 0.05, pw, 3.85, size=12)
    T.code_panel(s, "Sigma YAML · temporal_ordered (2/2)", panel_b,
                 T.MARGIN + pw + 0.3, T.CONTENT_Y + 0.05, pw, 3.85, size=12)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.95, T.CONTENT_W, 0.9,
            "Base rules elided; the correlation documents carry the logic: event_count (≥10, 10m) → temporal_ordered (burst, then success), grouped by TargetUserName + IpAddress.",
            size=16.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.35,
            "Validation: sigma check — 0 errors, 0 issues (status: test).",
            size=14.5, color=T.MUTED)

    # 15 — U1 in YARA-L
    code_slide(prs, "U1 in YARA-L", nxt(),
        "YARA-L joins two event variables, fail and ok, both USER_LOGIN split by security_result.action. The placeholder user binds them on target.user.userid — the account being authenticated — and a timestamp predicate forces the success after the failures. Match groups per user over ten minutes; count_distinct over event IDs avoids join-inflated counts, the classic multi-event trap; and the risk score aggregates with max because outcomes in match rules must aggregate. Sample input: twelve failures for svc-backup from 203.0.113.9 in four minutes, then one success — one detection, failed count twelve, risk eighty. Tuning knobs: threshold, window, and a jump-host reference list.",
        f"{SECOPS} §5.6",
        "YARA-L 2.0 · google-secops.md §5.6 (meta elided)", yaral_u1(),
        ["$user joins $fail and $ok on target.user.userid — the correlation key.",
         "count_distinct($fail.metadata.id) avoids join-inflated counts.",
         "In: 12× 4625 svc-backup, 203.0.113.9, 4 min → 4624. Out: $failed_count = 12, risk 80."],
        "Validation: syntax-reviewed against YARA-L 2.0 semantics; run in the rule editor / retrohunt before alerting.")

    # 16 — U1 in QRadar
    aql = X.first_code(QRADAR, "U1 — Brute force")
    s = T.content_slide(prs, "U1 in QRadar", SHORT, nxt(), TOTAL,
        "QRadar splits U1 into vocabulary and sentence. The building block counts: ten or more authentication-failure events with the same source IP and username in ten minutes. The rule adds a sequence test — the block, followed by a success with the same source IP and username within ten minutes — plus a guard excluding known auth-noise sources. The response creates an offense indexed on source IP, because attacker infrastructure is the pivot: one IP brute-forcing three accounts should be one offense, not three. The AQL hunt calibrates thresholds retrospectively; AQL has no join across event sets, which is exactly why the sequence test lives in the rule.",
        f"{QRADAR} §5 U1")
    T._box(s, T.MARGIN, T.CONTENT_Y + 0.05, 6.6, 3.55, radius=0.05)
    T._text(s, T.MARGIN + 0.3, T.CONTENT_Y + 0.25, 6.0, 0.45, "BB + sequence rule (CRE spec)", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN + 0.3, T.CONTENT_Y + 0.8, 6.0, 2.6, [
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("BB “N Failed Logons (10 in 10m)”: ", {"bold": True}), ("≥10 auth failures, same source IP + username, 10 min.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("Rule “Brute Force Then Success”: ", {"bold": True}), ("BB followed by success, same IP + username, 10 min.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("Guard: ", {"bold": True}), ("source not in BB:FalsePositive known-noise block.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("Response: ", {"bold": True}), ("offense indexed on source IP, severity high.", {})],
    ], size=16.5, space_after=9, line_spacing=1.12)
    T.code_panel(s, "AQL hunt · ibm-qradar.md §5 U1", aql, T.MARGIN + 6.9, T.CONTENT_Y + 0.05, T.CONTENT_W - 6.9, 3.55, size=12.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 0.9,
            "Index on source IP: one IP brute-forcing three accounts is one offense, not three. AQL has no JOIN across event sets — hence the sequence test in the rule.",
            size=16.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W, 0.35,
            "Validation: syntax-reviewed, not console-tested (verify in your environment).",
            size=14.5, color=T.MUTED)

    # 17 — U1 in FortiSIEM
    s = T.content_slide(prs, "U1 in FortiSIEM", SHORT, nxt(), TOTAL,
        "FortiSIEM builds U1 from two subpatterns. Subpattern A filters logon-failure events, groups by user and srcIpAddr, and counts ten or more in ten minutes. Subpattern B matches a success on the same group-by keys. A FOLLOWED_BY relationship joins them within ten minutes, and the incident fires High. The group-by is the rule: it forces burst and success to be the same actor against the same account; drop srcIpAddr and you have the distributed variant, a second higher-threshold rule. The XML below is an illustrative export shape only — the GUI spec is the definition. Sample: fourteen failures for svc-backup from 203.0.113.9, then a success — one High incident.",
        f"{FORTI} §5 U1")
    T._box(s, T.MARGIN, T.CONTENT_Y + 0.05, 6.6, 3.55, radius=0.05)
    T._text(s, T.MARGIN + 0.3, T.CONTENT_Y + 0.25, 6.0, 0.45, "Subpattern spec (the definition)", size=18, color=T.ACCENT, bold=True)
    T._text(s, T.MARGIN + 0.3, T.CONTENT_Y + 0.8, 6.0, 2.6, [
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("A (burst): ", {"bold": True}), ("Win-Security-4625, groupBy user + srcIpAddr, COUNT ≥10, 10m.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("B (success): ", {"bold": True}), ("Win-Security-4624, same groupBy, COUNT ≥1.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("A FOLLOWED_BY B ", {"bold": True}), ("within 10m → High incident; copy user, srcIpAddr, hostName.", {})],
        [("▸ ", {"color": T.ACCENT, "bold": True}), ("The group-by is the rule: ", {"bold": True}), ("same actor, same account.", {})],
    ], size=16.5, space_after=9, line_spacing=1.12)
    T.code_panel(s, "XML · fortisiem.md §5 U1 — illustrative export shape †", forti_u1_xml(),
                 T.MARGIN + 6.9, T.CONTENT_Y + 0.05, T.CONTENT_W - 6.9, 3.55, size=12)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.85, T.CONTENT_W, 0.9,
            "In: fourteen 4625, svc-backup, 203.0.113.9, 02:10–02:13 → 4624 at 02:13. Out: one High incident on SRV-BACKUP01.",
            size=16.5)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.85, T.CONTENT_W - 2.4, 0.35,
            "Validation: syntax-reviewed, not console-tested. XML = illustrative export shape (verify current).",
            size=14.5, color=T.MUTED)
    T.caution_badge(s, T.W - T.MARGIN - 2.1, T.CONTENT_Y + 4.8)

    # 18 — U1 in Wazuh
    code_slide(prs, "U1 in Wazuh", nxt(),
        "Wazuh counts first, then sequences. Rule 100101 narrows stock logon failures to remote logon types at level five — level-zero matches cannot feed if_matched_sid, so the feeder rule must alert at some level. Rule 100102 counts the tenth failure in three hundred seconds, pinned by two same_field constraints to one source and one account, at level ten. Rule 100103 fires on the success event, looking back six hundred seconds for the pattern under the same fields, at level fourteen: a guessed password that worked is an incident. Windows needs same_field on win.eventdata fields, because EventChannel carries the address there, not in the static srcip field.",
        f"{WAZUH} §5 U1",
        "Wazuh XML · wazuh.md §5 U1 (descriptions elided)", wazuh_u1(),
        ["100102 counts 10 in 300s; 100103 looks back 600s for the success.",
         "same_field on win.eventdata.* — same_srcip only works on static fields.",
         "In: 10× 4625 → 4624. Out: failures 1–9 L5, 10th L10, success L14."],
        "Validation: XML well-formedness validated in-repo + logtest fixtures; run wazuh-logtest on your version.")

    # 19 — Where the correlation key lives
    s = T.content_slide(prs, "Where the correlation key lives", SHORT, nxt(), TOTAL,
        "Every dialect must answer the same question: what makes the burst and the success the same story? Sigma groups by TargetUserName and IpAddress. YARA-L binds both events to the user placeholder over a ten-minute match. QRadar's sequence test requires the same source IP and username. FortiSIEM's shared group-by keys do the binding. Wazuh pins both rules with same_field on the decoded Windows fields — and note its window shape: it counts ten failures in three hundred seconds, then a six-hundred-second lookback for the success, so the burst window is tighter than the other dialects' ten minutes. The gotchas column is where translations silently break: join-inflated counts, coalescing, eventType strings, and same_srcip on Windows.",
        f"{SECOPS} §5.6 + {QRADAR} §5 U1 + {FORTI} §5 U1 + {WAZUH} §5 U1")
    T.table(s, ["Dialect", "Correlation key", "Window", "Gotcha"], [
        ["Sigma", "group-by TargetUserName + IpAddress", "10m (both documents)", "Backend correlation support varies; older backends emit base rules only"],
        ["YARA-L", "$user placeholder on target.user.userid", "match $user over 10m", "Join-inflated counts without count_distinct on event IDs"],
        ["QRadar", "Sequence test: same source IP + username", "10m burst, 10m sequence", "Event coalescing can compress the failures you count"],
        ["FortiSIEM", "Shared groupBy user, srcIpAddr", "10m + FOLLOWED_BY 10m", "eventType strings must match what your parser emits"],
        ["Wazuh", "same_field win.eventdata.ipAddress + targetUserName", "300s count → 600s lookback", "same_srcip fails on Windows EventChannel; use same_field"],
    ], col_widths=[1.0, 2.2, 1.5, 2.3], font=14, alt="Correlation key, window and gotcha per dialect")

    # 20 — Divider U2
    divider(prs, nxt(), "U2", "U2: Shadow-copy deletion (T1490)",
            "A single-event detection with five different command-line homes — and seven pattern variants that no two packs catch identically.",
            "U2 is shadow-copy deletion, ATT&CK T1490, inhibit system recovery: ransomware deleting volume shadow copies before encryption. Unlike U1 it is a single-event detection, so the translation problem moves: where does the command line live in each data model, and which spellings of the deletion does each pack's pattern actually catch? Those two questions fill the next three slides. There is no Sigma version of U2 yet — it is one of the open contributions on slide twenty-nine.",
            f"{SECOPS} §5.7 + {WAZUH} §5 U2")

    # 21 — Where the command line lives
    s = T.content_slide(prs, "Where the command line lives", SHORT, nxt(), TOTAL,
        "U2 fires on a process-creation event whose command line matches ransomware pre-encryption tooling, so first find the command line. In SecOps it sits on target.process.command_line — the launched process — while the parent you allowlist is principal.process; swapping those nouns is the classic UDM bug. QRadar often does not normalize it, so you extract a ProcessCommandLine custom property, optimized, because the production rule test depends on it. FortiSIEM matches its command-line attribute, which needs 4688 command-line auditing or Sysmon 1. Wazuh reads win.eventdata.commandLine, already decoded, anchored on stock rule 61603 for Sysmon process creation.",
        f"{SECOPS} §5.7 + {QRADAR} §5 U2 + {FORTI} §5 U2 + {WAZUH} §5 U2")
    T.table(s, ["Dialect", "Command line lives in", "Prerequisite / trap"], [
        ["SecOps (YARA-L)", "target.process.command_line (launched process)", "Parent = principal.process — the noun-role trap; allowlist the parent path"],
        ["QRadar", "Custom property ProcessCommandLine (regex-extracted)", "Must be optimized; applies only to events after deployment"],
        ["FortiSIEM", "Command-line attribute on process-creation events", "4688 needs command-line auditing; Sysmon 1 carries it natively"],
        ["Wazuh", "win.eventdata.commandLine via if_sid 61603 (Sysmon EID 1)", "No decoder needed — already decoded; PCRE2 field match"],
    ], col_widths=[1.3, 2.4, 2.6], font=14, row_h=0.92, alt="Command-line location per dialect")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.55, T.CONTENT_W, 0.4,
            "Sigma: no U2 file yet — an open contribution (slide 29). A rule on an empty attribute fails silently.",
            size=16, color=T.MUTED)

    # 22 — U2 coverage matrix (DESIGN §6 note 5, exact)
    s = T.content_slide(prs, "Which variants each pack catches", SHORT, nxt(), TOTAL,
        "This matrix is built from the four guide regexes exactly, pattern by pattern. All four packs catch vssadmin delete shadows and the wmic shadowcopy delete spelling — though Wazuh requires wmic shadowcopy delete adjacent, where SecOps and FortiSIEM allow text between. Resize shadowstorage is caught by SecOps and FortiSIEM only. Win32_ShadowCopy deletion is missed by FortiSIEM. Wbadmin deletion and bcdedit recovery tampering are SecOps and FortiSIEM patterns; in Wazuh they are suggested sibling rules, not part of rule 100201. Delete-ShadowCopy is Wazuh-only. Read the differences as contribution opportunities, not as a ranking: each dash is a concrete, reviewable improvement someone can land.",
        f"{SECOPS} §5.7 + {QRADAR} §5 U2 + {FORTI} §5 U2 + {WAZUH} §5 U2")
    T.table(s, ["Pattern", "SecOps", "QRadar", "FortiSIEM", "Wazuh"], [
        ["vssadmin delete shadows", "✓", "✓", "✓", "✓"],
        ["vssadmin resize shadowstorage", "✓", "—", "✓", "—"],
        ["wmic … shadowcopy delete", "✓", "✓", "✓", "✓"],
        ["Win32_ShadowCopy delete", "✓", "✓", "—", "✓"],
        ["wbadmin delete catalog/backup", "✓", "—", "✓", "—"],
        ["bcdedit recoveryenabled no", "✓", "✓", "✓", "—"],
        ["Delete-ShadowCopy", "—", "—", "—", "✓"],
    ], col_widths=[2.6, 0.9, 0.9, 1.0, 0.9], font=15, row_h=0.56, alt="U2 pattern coverage matrix by dialect")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.65, T.CONTENT_W, 0.55,
            "Differences = contribution opportunities. Wazuh wbadmin/bcdedit: suggested siblings, not in rule 100201; Wazuh wmic needs “wmic shadowcopy delete” adjacent.",
            size=15.5, color=T.MUTED)

    # 23 — Allowlist by identity
    s = T.content_slide(prs, "Allowlist by identity, not by string", SHORT, nxt(), TOTAL,
        "Backup software rotating snapshots is U2's false positive everywhere, and every dialect answers it the same way: allowlist who ran the command, not the command string. SecOps excludes the signed backup-agent parent path through a reference list. QRadar guards with a false-positive building block for backup admins and hosts. FortiSIEM requires the signed parent process plus the service account plus the host role. Wazuh adds a level-zero child rule for the known parent, account and window. String allowlists break the day the attacker renames the binary; identity allowlists survive it, and each exclusion carries an owner and an expiry.",
        f"{SECOPS} §5.7 + {QRADAR} §5 U2 + {FORTI} §5 U2 + {WAZUH} §5 U2")
    T.card_grid(s, [
        ("SecOps", "Exclude the parent path: not principal.process.file.full_path in regex %soc_backup_agent_paths — signed agent path + service account."),
        ("QRadar", "Guard block BB:FalsePositive: Backup Admins — username not in block, host not a backup server."),
        ("FortiSIEM", "Signed parent process + service account + host role (CMDB device-group exception). Never command string alone."),
        ("Wazuh", "Level-0 child rule: parent image + account + backup window. The parent rule keeps firing for everyone else."),
    ], cols=4, h=3.4)

    # 24 — Divider U3
    divider(prs, nxt(), "U3", "U3: TI indicator match (T1071 family)",
            "Four ways to hold an indicator, four expiry mechanisms — and one warning: a TI match is a lead, not a verdict.",
            "U3 is the threat-intel indicator match, in the T1071 application-layer protocol family. It is not one thing across dialects: SecOps joins events to a domain indicator in the entity graph, technique T1071.004, while QRadar, FortiSIEM and Wazuh match destination IPs, with Wazuh at T1071.001. The translation problem here is state: where the indicator list lives, how it expires, and how a stale entry becomes a false positive. The next slide compares the four holders side by side.",
            f"{SECOPS} §5.8 + {QRADAR} §5 U3 + {FORTI} §5 U3 + {WAZUH} §5 U3")

    # 25 — Four ways to hold an indicator
    s = T.content_slide(prs, "Four ways to hold an indicator", SHORT, nxt(), TOTAL,
        "SecOps joins a DNS event to a domain entity in the entity graph — U3 there is a domain match, T1071.004, and where Applied Threat Intelligence is licensed you prefer it for Mandiant indicators. QRadar holds IPs in a reference set with a per-feed TTL, thirty days for curated command-and-control, shorter for noisy feeds. FortiSIEM tests the destination against a watch list fed by FortiGuard IOC or STIX and TAXII sources, expiring IP and domain entries in thirty to ninety days. Wazuh looks the destination up in a CDB list with an IP-aware address_match_key. Everywhere the discipline is identical: TI matches are leads with expiry dates, not verdicts — check allowed versus blocked, confidence, and whether the indicator was malicious at event time.",
        f"{SECOPS} §5.8 + {QRADAR} §5 U3 + {FORTI} §5 U3 + {WAZUH} §5 U3")
    T.table(s, ["Dialect", "Indicator holder", "Match", "Expiry"], [
        ["SecOps", "Entity-graph DOMAIN_NAME context (your feeds; ATI where licensed)", "Event ↔ entity join on $domain (T1071.004)", "Filter on feed confidence/expiry where provided"],
        ["QRadar", "Reference set “TI: Malicious IPs” (TI app / STIX-TAXII / API)", "Destination IP in set, not local (T1071)", "Per-feed TTL — e.g. 30d curated C2, shorter for noisy feeds"],
        ["FortiSIEM", "Watch list TI-Malware-IPs (FortiGuard IOC, CSV/STIX)", "destIpAddr IN watch list (T1071)", "Confidence-tiered expiry: 30–90 days for IP/domain"],
        ["Wazuh", "CDB list etc/lists/ti-bad-ips (feed exports)", "address_match_key on dstip (T1071.001)", "Feed pipeline: ingest → expire → deploy → measure; restart to load"],
    ], col_widths=[1.0, 2.3, 1.9, 2.1], font=13.5, row_h=0.98, alt="Threat-intel indicator holders and expiry per dialect")
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.7, T.CONTENT_W, 0.4,
            "“TI matches are leads with expiry dates, not verdicts.” — allowed vs blocked? executed? malicious at event time?",
            size=16.5, color=T.ACCENT, bold=True)

    # 26 — Testing ladder
    s = T.content_slide(prs, "The testing ladder", SHORT, nxt(), TOTAL,
        "Testing climbs a ladder, and each rung catches a different failure. Syntax checks — sigma check, XML well-formedness, editor validation — catch malformed rules. Sample tests with logtest fixtures catch field-name and decoder mistakes against known inputs. Historical tests — retrohunt, AQL, Analytics search — calibrate thresholds against real traffic. A benign-trigger positive test proves the rule can fire at all: a rule that has never fired on a known positive is a hope, not a control. Shadow mode measures precision without paging anyone. Only then promote, and re-test after every parser change, because parser changes are detection changes.",
        f"{COMMON} §C")
    T.chevrons(s, ["Syntax / sigma check", "Samples + fixtures", "Historical search", "Benign trigger", "Shadow mode", "Promote"],
               y=T.CONTENT_Y + 0.7, active=3, alt="The six-rung testing ladder")
    T.bullets(s, [
        ("Samples: ", "wazuh-logtest fixtures in tests/wazuh/; editor test runs; replayed 4625/4624 samples."),
        ("Historical: ", "retrohunt (SecOps), AQL (QRadar), Analytics (FortiSIEM) calibrate thresholds on real traffic."),
        ("Shadow: ", "alerting off / offense action off / test mode / level 0 — precision measured, nobody paged."),
        ("Re-test after parser changes: ", "a parser that mis-maps produces detections that fire on the wrong entity."),
    ], y=T.CONTENT_Y + 2.4, size=18.5)

    # 27 — Validation, honestly
    s = T.content_slide(prs, "What “validated” means here, honestly", SHORT, nxt(), TOTAL,
        "This slide must appear, and its labels must never be upgraded. The Sigma pack passes sigma check with zero errors and zero issues, and converts cleanly — but its rules carry test status and must be validated against your onboarding. The YARA-L rules are syntax-reviewed against YARA-L 2.0 semantics, with editor and retrohunt runs still owed in a tenant. QRadar and FortiSIEM content is syntax-reviewed, not console-tested, and the FortiSIEM XML is an illustrative export shape. Wazuh XML is well-formedness-validated in-repo with logtest fixtures to run on your version. Honest labels are what let a reader trust the strong claims elsewhere.",
        f"{SIGMA_README} (What's here) + {QRADAR} §5 + {WAZUH} §5 U1")
    T.table(s, ["Dialect", "Validation status", "What you still owe"], [
        ["Sigma", "sigma check: 0 errors, 0 issues (20 files)", "Validate field names + log onboarding; status: test"],
        ["YARA-L (SecOps)", "Syntax-reviewed vs YARA-L 2.0 semantics", "Rule-editor test run / retrohunt before alerting"],
        ["QRadar", "Syntax-reviewed, not console-tested", "Verify test names + payloads in your Rule Wizard"],
        ["FortiSIEM", "Syntax-reviewed, not console-tested; XML illustrative", "Rule-test against replayed samples before activation"],
        ["Wazuh", "XML well-formedness validated + logtest fixtures", "Run wazuh-logtest on your version before production"],
    ], col_widths=[1.3, 2.6, 2.4], font=14, row_h=0.8, alt="Honest validation status per dialect")
    T.caution_badge(s, T.W - T.MARGIN - 2.1, 1.02)
    T._text(s, T.MARGIN, T.CONTENT_Y + 4.65, T.CONTENT_W - 2.4, 0.4,
            "Never upgrade these labels on a slide, in a ticket, or in an interview.",
            size=16, color=T.MUTED)

    # 28 — Converting Sigma: pipelines matter
    readme_lines = X.read(SIGMA_README).split("\n")
    convert_lines = [ln.strip() for ln in readme_lines if ln.strip().startswith("sigma convert -t splunk")]
    assert len(convert_lines) >= 2, "sigma convert examples not found in sigma/README.md"
    convert_code = "\n".join(["# Convert one rule", convert_lines[0], "", "# Convert the whole Windows folder", convert_lines[1]])
    s = T.content_slide(prs, "Converting Sigma: pipelines matter", SHORT, nxt(), TOTAL,
        "Sigma conversion is a pipeline problem. Backends translate Sigma fields such as TargetUserName and IpAddress into your SIEM's fields via pipelines — splunk_windows and splunk_sysmon_acceleration for Splunk. If a converted query references fields your onboarding does not produce, the fix is almost always in the pipeline or your field mapping, not in the rule. Before blaming a rule, check three things: is the log source onboarded, because no logs means no alerts, silently; is the auditing enabled, since script-block logging and command-line auditing are policy decisions; and do the field names match one real event, field by field?",
        f"{SIGMA_README} §Pipelines matter")
    T.code_panel(s, "bash · sigma/README.md (verbatim)", convert_code,
                 T.MARGIN, T.CONTENT_Y + 0.05, T.CONTENT_W, 1.95, size=12)
    T.bullets(s, [
        ("1 · Log source onboarded? ", "Each file's logsource states the dependency. No logs, no alerts — silently."),
        ("2 · Auditing enabled? ", "PowerShell 4104 and 4688 command-line auditing are policy decisions, not defaults."),
        ("3 · Field names match? ", "Compare the converted query against one real event, field by field."),
    ], y=T.CONTENT_Y + 2.35, size=18.5)

    # 29 — Your first contribution
    s = T.content_slide(prs, "Your first contribution", SHORT, nxt(), TOTAL,
        "The open work is concrete. U2 and U3 have no Sigma versions yet — the coverage matrix on slide twenty-two shows exactly which patterns a Sigma U2 should catch, and slide twenty-five shows what a Sigma U3 must express. Planned packs cover Linux, Email and Phishing, and EDR and Ransomware, plus the remaining Entra ID rules. The contribution contract is small: pick an explained rule without a Sigma file, one rule per file, carry the false positives and tuning notes across, explain your field choices in the pull request — and sigma check must pass with zero errors and zero issues before it merges.",
        f"{SIGMA_README} §Contributing a conversion")
    T.bullets(s, [
        ("U2 and U3 need Sigma versions: ", "slide 22's matrix is the spec; slide 25's holders are the design constraints."),
        ("Planned packs: ", "Linux, Email & Phishing, EDR & Ransomware; remaining Entra ID rules."),
        ("One rule per file: ", "title, unique ID, status: test, references, logsource, detection, level, tags, false positives."),
        ("sigma check must pass: ", "0 errors, 0 issues — and explain any place you narrowed the explained rule."),
        ("Counts to keep honest: ", "137 explained detections · 44 implementations · 20 Sigma files."),
    ], size=19)

    # 30 — Closing
    s = T.content_slide(prs, "Closing: where to go next", SHORT, nxt(), TOTAL,
        "You can now translate by intent: state the behaviour, entities, window, threshold and exclusions, then find where each dialect bends — a placeholder, a sequence test, a group-by, a same_field, a group-by in YAML. You know where the command line lives in four data models, which shadow-copy variants each pack catches, how four platforms hold an indicator, and what validated honestly means for each. Next, deck 07 turns this repo into interview preparation. The fastest way to learn the fifth dialect is to write it: U2 and U3 still need Sigma versions, and the ten-minute contribution path is in CONTRIBUTING.md.",
        f"{SIGMA_README} §Contributing a conversion + presentations/DESIGN.md §4.6")
    T.card_grid(s, [
        ("Repo", "github.com/Mitigating-attack/soc-siem-fundamentals — rules/, sigma/ and guides/siem-platforms/ §5 are this deck's sources. Licence: MIT."),
        ("Go deeper", "Next: Deck 07 SOC Career & Interview Prep. Re-read U1–U3 in the platform deck for the tool you run."),
        ("Contribute", "Pick a good first issue; the 10-minute path is in CONTRIBUTING.md. U2/U3 need Sigma versions — sigma check must pass."),
        ("Interview angle", "“How do you write a sequence detection?” — answer it in two dialects: placeholder join vs FOLLOWED_BY group-by."),
    ], cols=4, h=3.1)
    T._text(s, T.MARGIN, T.CONTENT_Y + 3.6, T.CONTENT_W, 1.3,
            "The detection is the idea; the query is just spelling.\nSister repo: github.com/Mitigating-attack/soc-interview-playbook",
            size=16.5, color=T.MUTED, line_spacing=1.25)

    assert n == TOTAL, f"slide count {n} != {TOTAL}"
    return n
