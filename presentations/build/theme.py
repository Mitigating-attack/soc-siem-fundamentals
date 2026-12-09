"""Theme + components for the SOC & SIEM Fundamentals deck series.

Implements presentations/DESIGN.md §3 with Theme B "Terminal Green"
(presentations/theme-samples/THEMES.md): near-black background,
matrix-green accents, monospace headings, WCAG contrast assertion,
alt text on diagrams, real title placeholders. Title slides carry the
series promo lockup; content-slide footers carry the brand, repo URL
and slide number.
Fonts: Liberation Mono (headings, kickers, code), Arial (body).
"""
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.oxml.ns import qn

# ---- tokens (Theme B — Terminal Green) ----
BG = RGBColor(0x05, 0x08, 0x05)
SURFACE = RGBColor(0x0D, 0x14, 0x0D)
SURFACE_ALT = RGBColor(0x14, 0x21, 0x14)
BORDER = RGBColor(0x1F, 0x3D, 0x24)
TEXT = RGBColor(0xE4, 0xF5, 0xE4)
MUTED = RGBColor(0xA7, 0xC4, 0xA7)
ACCENT = RGBColor(0x4A, 0xDE, 0x80)
ACCENT2 = RGBColor(0xA3, 0xE6, 0x35)
CAUTION = RGBColor(0xFB, 0xBF, 0x24)
CODE_BG = RGBColor(0x02, 0x04, 0x02)
CODE_KW = RGBColor(0x4A, 0xDE, 0x80)
CODE_STR = RGBColor(0xA3, 0xE6, 0x35)
CODE_COM = RGBColor(0x7F, 0xA3, 0x7F)

FONT = "Arial"
HEAD_FONT = "Liberation Mono"
CODE_FONT = "Liberation Mono"

W, H = 13.333, 7.5
MARGIN = 0.6
CONTENT_W = W - 2 * MARGIN  # 12.133
CONTENT_Y = 1.5
CONTENT_H = 5.3
FOOTER_Y = 7.02

REPO = "github.com/Mitigating-attack/soc-siem-fundamentals"


def _lum(c):
    def f(v):
        v = v / 255.0
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2])


def contrast(a, b):
    la, lb = _lum(a), _lum(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def check_contrast():
    pairs = [
        (TEXT, BG), (TEXT, SURFACE), (TEXT, SURFACE_ALT), (TEXT, CODE_BG),
        (MUTED, BG), (MUTED, SURFACE), (ACCENT, BG), (ACCENT, SURFACE),
        (CAUTION, BG), (CAUTION, SURFACE), (CODE_KW, CODE_BG),
        (CODE_STR, CODE_BG), (CODE_COM, CODE_BG), (BG, ACCENT),
        (ACCENT2, BG), (ACCENT2, SURFACE),
    ]
    bad = [(a, b, round(contrast(a, b), 2)) for a, b in pairs if contrast(a, b) < 4.5]
    assert not bad, f"contrast below 4.5:1: {bad}"
    return {f"{a}-{b}": round(contrast(a, b), 2) for a, b in pairs}


def set_alt(shape, text):
    try:
        el = shape._element
        for tag in ("nvSpPr", "nvGraphicFramePr", "nvGrpSpPr", "nvPicPr"):
            nv = el.find(f".//{qn('p:' + tag)}")
            if nv is not None:
                cnv = nv.find(qn("p:cNvPr"))
                if cnv is not None:
                    cnv.set("descr", text)
                    return
    except Exception:
        pass


def _bg(slide):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = BG


def _box(slide, x, y, w, h, fill=SURFACE, line=BORDER, line_w=1.0, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=None):
    sp = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    sp.fill.solid(); sp.fill.fore_color.rgb = fill
    if line is None:
        sp.line.fill.background()
    else:
        sp.line.color.rgb = line; sp.line.width = Pt(line_w)
    sp.shadow.inherit = False
    if radius is not None:
        try: sp.adjustments[0] = radius
        except Exception: pass
    return sp


def _text(slide, x, y, w, h, runs, size=20, color=TEXT, bold=False, align=PP_ALIGN.LEFT,
          anchor=MSO_ANCHOR.TOP, font=FONT, line_spacing=1.05, space_after=6):
    """runs: str, or list of paragraphs; each paragraph str or list of (txt, dict) runs."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    if isinstance(runs, str):
        runs = [runs]
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        p.space_after = Pt(space_after)
        if isinstance(para, str):
            para = [(para, {})]
        for txt, opts in para:
            r = p.add_run(); r.text = txt
            r.font.name = opts.get("font", font)
            r.font.size = Pt(opts.get("size", size))
            r.font.bold = opts.get("bold", bold)
            r.font.italic = opts.get("italic", False)
            r.font.color.rgb = opts.get("color", color)
    return tb


BRAND = "The Blue Team Files · Red Team Revolution"


def _footer(slide, deck_short, n, total):
    _text(slide, MARGIN, FOOTER_Y, 4.6, 0.3, BRAND, size=11, color=MUTED)
    _text(slide, 6.2, FOOTER_Y, 4.8, 0.3, REPO, size=10, color=MUTED, align=PP_ALIGN.RIGHT)
    _text(slide, W - MARGIN - 1.1, FOOTER_Y, 1.1, 0.3, f"{n} / {total}", size=11, color=MUTED, align=PP_ALIGN.RIGHT)


def _notes(slide, text, source):
    slide.notes_slide.notes_text_frame.text = f"{text}\nSource: {source}"


def content_slide(prs, title, deck_short, n, total, notes, source, purpose=None):
    slide = prs.slides.add_slide(prs.slide_layouts[5])  # Title Only
    _bg(slide)
    t = slide.shapes.title
    t.left, t.top, t.width, t.height = Inches(MARGIN), Inches(0.42), Inches(CONTENT_W), Inches(0.75)
    tf = t.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]; p.text = title
    p.alignment = PP_ALIGN.LEFT
    p.font.name = HEAD_FONT; p.font.bold = True; p.font.color.rgb = TEXT
    p.font.size = Pt(29 if len(title) <= 44 else (26 if len(title) <= 52 else 23))
    rule = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(MARGIN), Inches(1.18), Inches(2.0), Inches(0.05))
    rule.fill.solid(); rule.fill.fore_color.rgb = ACCENT; rule.line.fill.background(); rule.shadow.inherit = False
    if purpose:
        _text(slide, MARGIN + 2.2, 1.08, CONTENT_W - 2.2, 0.35, purpose, size=15, color=MUTED)
    _footer(slide, deck_short, n, total)
    _notes(slide, notes, source)
    return slide


def title_slide(prs, deck_no, title, subtitle, notes, source, metrics=None):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    _bg(slide)
    bar = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(MARGIN), Inches(1.55), Inches(0.12), Inches(3.1))
    bar.fill.solid(); bar.fill.fore_color.rgb = ACCENT; bar.line.fill.background(); bar.shadow.inherit = False
    _text(slide, MARGIN + 0.45, 1.55, 8.5, 0.4, "THE BLUE TEAM FILES", size=17, color=ACCENT, bold=True, font=HEAD_FONT)
    _text(slide, W - MARGIN - 3.2, 1.55, 3.2, 0.4, f"DECK {deck_no}", size=13, color=MUTED, bold=True, font=HEAD_FONT, align=PP_ALIGN.RIGHT)
    t = slide.shapes.add_textbox(Inches(MARGIN + 0.45), Inches(2.0), Inches(11.8), Inches(1.5))
    tf = t.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]; p.text = title
    p.font.name = HEAD_FONT; p.font.size = Pt(44); p.font.bold = True; p.font.color.rgb = TEXT
    _text(slide, MARGIN + 0.45, 3.15, 11.8, 0.7, subtitle, size=21, color=MUTED)
    _text(slide, MARGIN + 0.45, 4.05, 11.8, 0.5,
          [[("Red Team Revolution", {"bold": True, "color": TEXT}), ("  ·  by Rizwan Ahmed", {"color": MUTED})]], size=18)
    cards = metrics or [("137", "detections", "10 rule packs"),
                        ("44", "platform implementations", "4 dialects"),
                        ("4", "SIEMs compared", "one template")]
    gap = 0.3
    cw = (CONTENT_W - gap * (len(cards) - 1)) / len(cards)
    for i, (num, label, sub) in enumerate(cards):
        x = MARGIN + i * (cw + gap)
        _box(slide, x, 4.85, cw, 1.25, radius=0.06)
        _text(slide, x + 0.25, 4.98, cw - 0.5, 0.55, num, size=30, color=ACCENT, bold=True, font=HEAD_FONT)
        _text(slide, x + 0.25, 5.55, cw - 0.5, 0.3, label, size=14, color=TEXT, bold=True)
        _text(slide, x + 0.25, 5.82, cw - 0.5, 0.3, sub, size=12, color=MUTED)
    _text(slide, MARGIN, 6.9, 8.5, 0.35, f"SOC & SIEM Fundamentals · {REPO}", size=13, color=MUTED)
    _text(slide, W - MARGIN - 3.2, 6.9, 3.2, 0.35, "Last verified 2026-12", size=13, color=MUTED, align=PP_ALIGN.RIGHT)
    _notes(slide, notes, source)
    return slide


def bullets(slide, items, x=MARGIN, y=CONTENT_Y + 0.15, w=CONTENT_W, size=20, gap=10):
    paras = []
    for it in items:
        if isinstance(it, tuple):  # (bold_lead, rest)
            paras.append([("▸ ", {"color": ACCENT, "bold": True}), (it[0], {"bold": True}), (it[1], {})])
        else:
            paras.append([("▸ ", {"color": ACCENT, "bold": True}), (it, {})])
    return _text(slide, x, y, w, CONTENT_H - 0.3, paras, size=size, space_after=gap, line_spacing=1.12)


def quote(slide, text, x, y, w, size=24):
    _box(slide, x, y, 0.08, 1.15, fill=ACCENT, line=None, shape=MSO_SHAPE.RECTANGLE)
    return _text(slide, x + 0.3, y + 0.08, w - 0.3, 1.1, f"“{text}”", size=size, color=TEXT, bold=True, line_spacing=1.15)


def metric_cards(slide, cards, y=CONTENT_Y + 0.5, h=2.2):
    n = len(cards)
    gap = 0.3
    w = (CONTENT_W - gap * (n - 1)) / n
    for i, (num, label, sub) in enumerate(cards):
        x = MARGIN + i * (w + gap)
        _box(slide, x, y, w, h, radius=0.06)
        nsize = 44 if len(num) <= 6 else (30 if len(num) <= 14 else 23)
        _text(slide, x + 0.25, y + 0.28, w - 0.5, 0.85, num, size=nsize, color=ACCENT, bold=True,
              font=HEAD_FONT, anchor=MSO_ANCHOR.MIDDLE, line_spacing=1.0)
        _text(slide, x + 0.25, y + 1.16, w - 0.5, 0.58, label, size=15, color=TEXT, bold=True, line_spacing=1.05)
        if sub:
            _text(slide, x + 0.25, y + h - 0.46, w - 0.5, 0.42, sub, size=12.5, color=MUTED, line_spacing=1.05)
    set_alt(slide.shapes[-1], "Metric cards: " + "; ".join(f"{c[0]} {c[1]}" for c in cards))


def card_grid(slide, cards, cols, y=CONTENT_Y + 0.2, h=None):
    rows = (len(cards) + cols - 1) // cols
    gap = 0.28
    w = (CONTENT_W - gap * (cols - 1)) / cols
    if h is None:
        h = (CONTENT_H - 0.4 - gap * (rows - 1)) / rows
    for i, (head, body) in enumerate(cards):
        x = MARGIN + (i % cols) * (w + gap)
        yy = y + (i // cols) * (h + gap)
        _box(slide, x, yy, w, h, radius=0.06)
        _text(slide, x + 0.25, yy + 0.18, w - 0.5, 0.5, head, size=18, color=ACCENT, bold=True)
        _text(slide, x + 0.25, yy + 0.72, w - 0.5, h - 0.85, body, size=15.5, color=TEXT, line_spacing=1.12)
    set_alt(slide.shapes[-1], "Cards: " + "; ".join(c[0] for c in cards))


def table(slide, headers, rows, col_widths=None, y=CONTENT_Y + 0.1, font=14.5, header_font=15,
          row_h=None, alt="Table"):
    nrows, ncols = len(rows) + 1, len(headers)
    total_h = CONTENT_H - 0.25
    gf = slide.shapes.add_table(nrows, ncols, Inches(MARGIN), Inches(y), Inches(CONTENT_W), Inches(total_h))
    tbl = gf.table
    tbl.first_row = False; tbl.horz_banding = False
    if col_widths:
        s = sum(col_widths)
        for i, cw in enumerate(col_widths):
            tbl.columns[i].width = Emu(int(Inches(CONTENT_W) * cw / s))
    hh = 0.5
    bh = row_h or (total_h - hh) / max(len(rows), 1)
    tbl.rows[0].height = Inches(hh)
    for r in range(1, nrows):
        tbl.rows[r].height = Inches(bh)
    def style(cell, text, bold, fill, size, color=TEXT):
        cell.fill.solid(); cell.fill.fore_color.rgb = fill
        cell.margin_left = Inches(0.12); cell.margin_right = Inches(0.08)
        cell.margin_top = Inches(0.04); cell.margin_bottom = Inches(0.04)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf = cell.text_frame; tf.word_wrap = True
        tf.clear()
        p = tf.paragraphs[0]; p.line_spacing = 1.05
        # † caution glyph in amber
        parts = text.split("†")
        for j, part in enumerate(parts):
            if part:
                r = p.add_run(); r.text = part
                r.font.name = FONT; r.font.size = Pt(size); r.font.bold = bold; r.font.color.rgb = color
            if j < len(parts) - 1:
                r = p.add_run(); r.text = " †"
                r.font.name = FONT; r.font.size = Pt(size); r.font.bold = True; r.font.color.rgb = CAUTION
    for i, htxt in enumerate(headers):
        style(tbl.cell(0, i), htxt, True, SURFACE_ALT, header_font)
    for r, row in enumerate(rows):
        fill = SURFACE if r % 2 == 0 else BG
        for c, val in enumerate(row):
            style(tbl.cell(r + 1, c), str(val), c == 0, fill, font)
    set_alt(gf, alt)
    return gf


def flow(slide, steps, y=CONTENT_Y + 1.4, active=None, alt="Flow diagram"):
    n = len(steps)
    gap = 0.32
    w = (CONTENT_W - gap * (n - 1)) / n
    h = 1.5
    for i, s in enumerate(steps):
        x = MARGIN + i * (w + gap)
        is_active = (active is not None and i == active)
        sp = _box(slide, x, y, w, h, fill=SURFACE, line=ACCENT if is_active else BORDER,
                  line_w=2.25 if is_active else 1.0, radius=0.12)
        _text(slide, x + 0.08, y + 0.18, w - 0.16, h - 0.3, s, size=16, bold=True,
              align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE, line_spacing=1.05)
        if i < n - 1:
            ar = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x + w + 0.03), Inches(y + h / 2 - 0.11),
                                        Inches(gap - 0.06), Inches(0.22))
            ar.fill.solid(); ar.fill.fore_color.rgb = BORDER; ar.line.fill.background(); ar.shadow.inherit = False
    set_alt(slide.shapes[-1], alt + ": " + " → ".join(steps))


def chevrons(slide, steps, y=CONTENT_Y + 1.1, active=None, alt="Phases"):
    n = len(steps)
    w = CONTENT_W / n + 0.18
    h = 1.15
    for i, s in enumerate(steps):
        x = MARGIN + i * (CONTENT_W / n)
        is_active = (active is not None and i == active)
        sp = slide.shapes.add_shape(MSO_SHAPE.CHEVRON, Inches(x), Inches(y), Inches(w), Inches(h))
        sp.fill.solid(); sp.fill.fore_color.rgb = ACCENT if is_active else SURFACE
        sp.line.color.rgb = BORDER; sp.line.width = Pt(1); sp.shadow.inherit = False
        _text(slide, x + 0.22, y + 0.12, w - 0.4, h - 0.2, s, size=14.5, bold=True,
              color=BG if is_active else TEXT, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE, line_spacing=1.0)
    set_alt(slide.shapes[-1], alt + ": " + " → ".join(steps))


def timeline(slide, events, y=CONTENT_Y + 1.9, alt="Timeline"):
    n = len(events)
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(MARGIN + 0.3), Inches(y), Inches(CONTENT_W - 0.6), Inches(0.045))
    line.fill.solid(); line.fill.fore_color.rgb = BORDER; line.line.fill.background(); line.shadow.inherit = False
    w = CONTENT_W / n
    for i, (t, label) in enumerate(events):
        cx = MARGIN + w * i + w / 2
        dot = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(cx - 0.11), Inches(y - 0.09), Inches(0.22), Inches(0.22))
        dot.fill.solid(); dot.fill.fore_color.rgb = ACCENT; dot.line.fill.background(); dot.shadow.inherit = False
        _text(slide, cx - w / 2 + 0.08, y - 0.62, w - 0.16, 0.4, t, size=17, color=ACCENT, bold=True, align=PP_ALIGN.CENTER)
        _text(slide, cx - w / 2 + 0.08, y + 0.32, w - 0.16, 1.5, label, size=14.5, color=TEXT, align=PP_ALIGN.CENTER, line_spacing=1.1)
    set_alt(slide.shapes[-1], alt + ": " + "; ".join(f"{t} {l}" for t, l in events))


def caution_badge(slide, x, y, text="verify current"):
    sp = _box(slide, x, y, 1.95, 0.38, fill=BG, line=CAUTION, line_w=1.25, radius=0.5)
    _text(slide, x, y + 0.045, 1.95, 0.3, text, size=11, color=CAUTION, bold=True, align=PP_ALIGN.CENTER)
    return sp


def code_panel(slide, label, code, x, y, w, h, size=13):
    _box(slide, x, y, w, h, fill=CODE_BG, line=BORDER, radius=0.04)
    _text(slide, x + 0.22, y + 0.14, w - 0.44, 0.32, label, size=12.5, color=CODE_KW, bold=True, font=CODE_FONT)
    lines = code.strip("\n").split("\n")
    paras = []
    for ln in lines:
        stripped = ln.strip()
        col = CODE_COM if stripped.startswith(("//", "#", "<!--", "--")) else TEXT
        paras.append([(ln if ln else " ", {"color": col, "font": CODE_FONT, "size": size})])
    _text(slide, x + 0.22, y + 0.5, w - 0.4, h - 0.58, paras, size=size, font=CODE_FONT,
          line_spacing=1.12, space_after=1)
    set_alt(slide.shapes[-1], f"Code panel: {label}")


def numbered_steps(slide, steps, y=CONTENT_Y + 0.25):
    paras = []
    for i, (head, body) in enumerate(steps):
        paras.append([(f"{i+1}.  ", {"color": ACCENT, "bold": True}), (head + " — ", {"bold": True}), (body, {})])
    return _text(slide, MARGIN, y, CONTENT_W, CONTENT_H - 0.3, paras, size=19, space_after=14, line_spacing=1.15)
