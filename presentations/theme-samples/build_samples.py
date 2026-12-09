"""Build 4 presentation theme samples (3 slides each) for selection.

Themes: A Midnight Ops, B Terminal Green, C Clean Light, D Red Team Bold.
Every title slide carries the promo lockup; WCAG contrast asserted per theme.
"""
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
import os

OUT = os.path.dirname(os.path.abspath(__file__))
W, H = 13.333, 7.5
M = 0.6
CW = W - 2 * M
REPO = "github.com/Mitigating-attack/soc-siem-fundamentals"
BRAND = "The Blue Team Files · Red Team Revolution"

def C(h): return RGBColor(int(h[0:2],16), int(h[2:4],16), int(h[4:6],16))

THEMES = {
 "A": dict(name="Midnight Ops", bg=C("0B1220"), surface=C("16213A"), surface2=C("1E2C4A"),
   border=C("2A3A5C"), text=C("E6EDF7"), muted=C("A9B6CC"), accent=C("22D3EE"),
   accent2=C("2DD4BF"), codebg=C("0A0F1A"), codekw=C("7DD3FC"), codecom=C("8B9BB4"),
   head="Arial", body="Arial", mono="Liberation Mono", upper=False),
 "B": dict(name="Terminal Green", bg=C("050805"), surface=C("0D140D"), surface2=C("142114"),
   border=C("1F3D24"), text=C("E4F5E4"), muted=C("A7C4A7"), accent=C("4ADE80"),
   accent2=C("A3E635"), codebg=C("020402"), codekw=C("4ADE80"), codecom=C("7FA37F"),
   head="Liberation Mono", body="Arial", mono="Liberation Mono", upper=False),
 "C": dict(name="Clean Light", bg=C("FFFFFF"), surface=C("F1F5F9"), surface2=C("E2E8F0"),
   border=C("CBD5E1"), text=C("0F172A"), muted=C("475569"), accent=C("2563EB"),
   accent2=C("B45309"), codebg=C("0F172A"), codekw=C("7DD3FC"), codecom=C("94A3B8"),
   head="Arial", body="Arial", mono="Liberation Mono", upper=False),
 "D": dict(name="Red Team Bold", bg=C("171717"), surface=C("262626"), surface2=C("333333"),
   border=C("404040"), text=C("F5F5F5"), muted=C("B5B5B5"), accent=C("F87171"),
   accent2=C("EF4444"), codebg=C("0A0A0A"), codekw=C("FCA5A5"), codecom=C("A3A3A3"),
   head="Arial", body="Arial", mono="Liberation Mono", upper=True),
}

def _lum(c):
    def f(v):
        v = v/255.0
        return v/12.92 if v <= 0.03928 else ((v+0.055)/1.055)**2.4
    return 0.2126*f(c[0]) + 0.7152*f(c[1]) + 0.0722*f(c[2])

def contrast(a,b):
    la,lb = _lum(a),_lum(b); hi,lo = max(la,lb),min(la,lb)
    return (hi+0.05)/(lo+0.05)

for k,t in THEMES.items():
    pairs = [(t["text"],t["bg"]),(t["text"],t["surface"]),(t["muted"],t["bg"]),
             (t["muted"],t["surface"]),(t["accent"],t["bg"]),(t["accent"],t["surface"]),
             (t["text"],t["codebg"]),(t["codekw"],t["codebg"]),(t["codecom"],t["codebg"])]
    if k=="C":
        pairs = [(t["text"],t["bg"]),(t["text"],t["surface"]),(t["muted"],t["bg"]),
                 (t["muted"],t["surface"]),(t["accent"],t["bg"]),(t["accent"],t["surface"]),
                 (t["accent2"],t["bg"]),(C("E6EDF7"),t["codebg"]),(t["codekw"],t["codebg"]),(t["codecom"],t["codebg"])]
    bad = [(a,b,round(contrast(a,b),2)) for a,b in pairs if contrast(a,b)<4.5]
    assert not bad, f"Theme {k} contrast fail: {bad}"
    print(f"Theme {k} ({t['name']}): contrast OK, min {min(round(contrast(a,b),2) for a,b in pairs)}:1")

def bg(slide,t):
    f = slide.background.fill; f.solid(); f.fore_color.rgb = t["bg"]

def box(slide,t,x,y,w,h,fill=None,line=None,lw=1.0,shape=MSO_SHAPE.ROUNDED_RECTANGLE,radius=0.06):
    sp = slide.shapes.add_shape(shape, Inches(x),Inches(y),Inches(w),Inches(h))
    sp.fill.solid(); sp.fill.fore_color.rgb = fill or t["surface"]
    if line is None: sp.line.fill.background()
    else: sp.line.color.rgb = line; sp.line.width = Pt(lw)
    sp.shadow.inherit = False
    try: sp.adjustments[0] = radius
    except Exception: pass
    return sp

def text(slide,t,x,y,w,h,runs,size=20,color=None,bold=False,align=PP_ALIGN.LEFT,
         anchor=MSO_ANCHOR.TOP,font=None,ls=1.08,sa=6):
    tb = slide.shapes.add_textbox(Inches(x),Inches(y),Inches(w),Inches(h))
    tf = tb.text_frame; tf.word_wrap = True; tf.vertical_anchor = anchor
    tf.margin_left=tf.margin_right=tf.margin_top=tf.margin_bottom=0
    if isinstance(runs,str): runs=[runs]
    for i,para in enumerate(runs):
        p = tf.paragraphs[0] if i==0 else tf.add_paragraph()
        p.alignment = align; p.line_spacing = ls; p.space_after = Pt(sa)
        if isinstance(para,str): para=[(para,{})]
        for txt,opts in para:
            r = p.add_run(); r.text = txt
            r.font.name = opts.get("font", font or t["body"])
            r.font.size = Pt(opts.get("size",size)); r.font.bold = opts.get("bold",bold)
            r.font.italic = opts.get("italic",False)
            r.font.color.rgb = opts.get("color", color or t["text"])
    return tb

def footer(slide,t,theme_key,n,total=12):
    text(slide,t,M,7.05,4.6,0.3,BRAND,size=11,color=t["muted"])
    text(slide,t,6.2,7.05,4.8,0.3,REPO,size=10,color=t["muted"],align=PP_ALIGN.RIGHT)
    text(slide,t,W-M-1.1,7.05,1.1,0.3,f"{n} / {total}",size=11,color=t["muted"],align=PP_ALIGN.RIGHT)
    # theme chip top-right
    chip = box(slide,t,W-M-2.3,0.32,2.3,0.4,fill=t["surface"],line=t["accent"],lw=1.25,radius=0.5)
    text(slide,t,W-M-2.3,0.395,2.3,0.3,f"THEME {theme_key} · {t['name'].upper()}",size=10.5,color=t["accent"],bold=True,align=PP_ALIGN.CENTER,font=t["mono"])

def head(slide,t,title,purpose=None):
    ttl = title.upper() if t["upper"] else title
    text(slide,t,M,0.42,CW-2.6,0.75,ttl,size=30,color=t["text"],bold=True,font=t["head"])
    rule = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE,Inches(M),Inches(1.2),Inches(2.0),Inches(0.05))
    rule.fill.solid(); rule.fill.fore_color.rgb=t["accent"]; rule.line.fill.background(); rule.shadow.inherit=False
    if purpose:
        text(slide,t,M+2.2,1.08,CW-2.2,0.35,purpose,size=14.5,color=t["muted"])

def notes(slide,txt):
    slide.notes_slide.notes_text_frame.text = txt + "\nSource: guides/siem-platforms/README.md"

prs = Presentation()
prs.slide_width = Inches(W); prs.slide_height = Inches(H)
blank = prs.slide_layouts[6]

YARAL = """rule brute_force_then_success {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "10+ failed logons, then a success"
  events:
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $ok.metadata.event_type = "USER_LOGIN"
    $ok.security_result.action = "ALLOW"
    $fail.target.user.userid = $ok.target.user.userid
  match:
    $userid over 10m
  outcome:
    $failed = count_distinct($fail.metadata.id)
    $risk = max(80)
  condition:
    $failed >= 10 and $ok
}"""

AQL = """SELECT username, COUNT(*) AS fails
FROM events
WHERE qid = 5000025          -- logon failure
  AND logontype IN (3, 10)    -- network / RDP
GROUP BY username
HAVING fails >= 10
LAST 10 MINUTES

-- Then pivot: same username,
-- logon success (4624) within 10m
-- -> offense: brute force succeeded"""

TABLE_ROWS = [
 ("1 · Raw log", "One line of text from the source. Nothing is searchable yet.", "An account failed to log on. Account Name: jdoe … Event ID 4625"),
 ("2 · Parsing", "Split the line into named fields: who, what, when, where.", "user=jdoe · event_id=4625 · src_ip=203.0.113.9 · logon_type=3"),
 ("3 · Normalization", "Map fields to one common model, so every vendor speaks alike.", "user → target.user.userid · outcome → BLOCK (same in all 4 SIEMs)"),
 ("4 · Enrichment", "Add context: asset owner, threat intel, geo, criticality.", "src_ip 203.0.113.9 = known scanner → raise risk score"),
]

n = 0
for key,t in THEMES.items():
    # ---- Slide 1: title with promo lockup ----
    n += 1
    s = prs.slides.add_slide(blank); bg(s,t)
    # accent bar + top brand band
    bar = s.shapes.add_shape(MSO_SHAPE.RECTANGLE,Inches(M),Inches(1.55),Inches(0.12),Inches(3.1))
    bar.fill.solid(); bar.fill.fore_color.rgb=t["accent"]; bar.line.fill.background(); bar.shadow.inherit=False
    text(s,t,M+0.45,1.55,11.5,0.4,"THE BLUE TEAM FILES",size=17,color=t["accent"],bold=True,font=t["mono"])
    ttl = "FOUR SIEMS, ONE JOB" if t["upper"] else "Four SIEMs, One Job"
    text(s,t,M+0.45,2.0,11.8,1.5,ttl,size=46,color=t["text"],bold=True,font=t["head"])
    text(s,t,M+0.45,3.15,11.8,0.7,"Google SecOps · IBM QRadar · FortiSIEM · Wazuh — compared for SOC analysts",size=21,color=t["muted"])
    text(s,t,M+0.45,4.05,11.8,0.5,[[("Red Team Revolution", {"bold":True,"color":t["text"]}), ("  ·  by Rizwan Ahmed", {"color":t["muted"]})]],size=18)
    # metric strip
    cards = [("137","detections","10 rule packs"),("44","platform implementations","4 dialects"),("4","SIEMs compared","one template")]
    cw_ = (CW-0.6)/3
    for i,(num,lab,sub) in enumerate(cards):
        x = M + i*(cw_+0.3)
        box(s,t,x,4.85,cw_,1.25)
        text(s,t,x+0.25,4.98,cw_-0.5,0.55,num,size=30,color=t["accent"],bold=True,font=t["head"])
        text(s,t,x+0.25,5.55,cw_-0.5,0.3,lab,size=14,color=t["text"],bold=True)
        text(s,t,x+0.25,5.82,cw_-0.5,0.3,sub,size=12,color=t["muted"])
    text(s,t,M,6.9,8.5,0.35,f"SOC & SIEM Fundamentals · {REPO}",size=13,color=t["muted"])
    text(s,t,W-M-3.2,6.9,3.2,0.35,f"THEME {key}",size=13,color=t["accent"],bold=True,align=PP_ALIGN.RIGHT,font=t["mono"])
    notes(s,f"Theme {key} sample — title slide with promo lockup.")

    # ---- Slide 2: concept with table ----
    n += 1
    s = prs.slides.add_slide(blank); bg(s,t)
    head(s,t,"Parsing & Normalization","from raw log to searchable event — one 4625, four steps")
    footer(s,t,key,n)
    headers = ["Stage","What happens","Example — Windows Event 4625"]
    rows = TABLE_ROWS
    gf = s.shapes.add_table(len(rows)+1,3,Inches(M),Inches(1.6),Inches(CW),Inches(4.15))
    tbl = gf.table; tbl.first_row=False; tbl.horz_banding=False
    widths=[2.6,4.6,4.93]
    for i,w_ in enumerate(widths): tbl.columns[i].width = Emu(int(Inches(CW)*w_/sum(widths)))
    tbl.rows[0].height = Inches(0.5)
    for r in range(1,len(rows)+1): tbl.rows[r].height = Inches(0.91)
    def cell(c,txt,bold,fill,size,color):
        c.fill.solid(); c.fill.fore_color.rgb=fill
        c.margin_left=Inches(0.12); c.margin_right=Inches(0.08); c.margin_top=Inches(0.04); c.margin_bottom=Inches(0.04)
        c.vertical_anchor=MSO_ANCHOR.MIDDLE
        tf=c.text_frame; tf.word_wrap=True; tf.clear()
        p=tf.paragraphs[0]; p.line_spacing=1.05
        r=p.add_run(); r.text=txt; r.font.name=t["body"]; r.font.size=Pt(size); r.font.bold=bold; r.font.color.rgb=color
    for i,htxt in enumerate(headers):
        cell(tbl.cell(0,i),htxt,True,t["surface2"],15,t["text"])
    for r,row in enumerate(rows):
        fill = t["surface"] if r%2==0 else t["bg"]
        cell(tbl.cell(r+1,0),row[0],True,fill,14.5,t["accent"])
        cell(tbl.cell(r+1,1),row[1],False,fill,14,t["text"])
        cell(tbl.cell(r+1,2),row[2],False,fill,13,t["text"])
    # takeaway strip
    box(s,t,M,5.95,CW,0.75,fill=t["surface"],line=t["accent"],lw=1.25)
    text(s,t,M+0.25,6.08,CW-0.5,0.55,[[("Why it matters:  ",{"bold":True,"color":t["accent"]}),("detections only work on normalized fields — parse once, detect everywhere.",{"color":t["text"]})]],size=15.5)
    notes(s,f"Theme {key} sample — concept slide with table.")

    # ---- Slide 3: code ----
    n += 1
    s = prs.slides.add_slide(blank); bg(s,t)
    head(s,t,"One Detection, Two Dialects","U1 · brute force, then success")
    footer(s,t,key,n)
    pw = (CW-0.3)/2
    for i,(label,code) in enumerate([("GOOGLE SECOPS · YARA-L",YARAL),("IBM QRADAR · AQL",AQL)]):
        x = M + i*(pw+0.3)
        box(s,t,x,1.6,pw,4.55,fill=t["codebg"],line=t["border"],radius=0.04)
        text(s,t,x+0.22,1.74,pw-0.44,0.32,label,size=12.5,color=t["codekw"],bold=True,font=t["mono"])
        codetext = C("E6EDF7") if key=="C" else t["text"]
        paras=[]
        for ln in code.split("\n"):
            col = t["codecom"] if ln.strip().startswith(("--","//")) else codetext
            paras.append([(ln if ln else " ",{"color":col,"font":t["mono"],"size":10.5})])
        text(s,t,x+0.22,2.08,pw-0.4,3.95,paras,size=10.5,font=t["mono"],ls=1.08,sa=1)
    box(s,t,M,6.3,CW,0.55,fill=t["surface"],line=t["border"])
    text(s,t,M+0.25,6.4,CW-0.5,0.4,[[("Same logic, four languages:  ",{"bold":True,"color":t["accent"]}),("10+ failures → 1 success → alert. Full packs in the repo.",{"color":t["text"]})]],size=14)
    notes(s,f"Theme {key} sample — code slide.")

out = os.path.join(OUT,"theme-samples.pptx")
prs.save(out)
print("saved", out, "slides:", len(prs.slides._sldIdLst))
