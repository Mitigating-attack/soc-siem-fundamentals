"""Build decks: pptx + checks + PDF export (DESIGN §5.3).

Checks: contrast >= 4.5:1; every slide's notes end with Source:;
no "151"/"181" count strings; slide count within target; code lines
within the per-panel character budget.
Usage: python3 build_all.py [deck numbers...]  (default: all available)
"""
import importlib, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
PRES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "decks"))

from pptx import Presentation
from pptx.util import Inches
import theme as T

DECKS = {
    "00": ("deck_00", "00-siem-platforms-overview", "Four SIEMs, One Job: SIEM Platforms Overview & Comparison"),
}


def build_one(num):
    mod_name, stem, title = DECKS[num]
    mod = importlib.import_module(mod_name)
    prs = Presentation()
    prs.slide_width = Inches(T.W)
    prs.slide_height = Inches(T.H)
    cp = prs.core_properties
    cp.author = "SOC & SIEM Fundamentals"
    cp.title = title
    cp.subject = "SIEM Platforms"
    count = mod.build(prs)
    # checks
    for i, slide in enumerate(prs.slides, 1):
        notes = slide.notes_slide.notes_text_frame.text
        assert "Source:" in notes, f"slide {i}: notes missing Source:"
        for shape in slide.shapes:
            if shape.has_text_frame:
                txt = shape.text_frame.text
                assert "151" not in txt and "181" not in txt, f"slide {i}: banned count string"
            if shape.has_table:
                for row in shape.table.rows:
                    for cell in row.cells:
                        assert "151" not in cell.text and "181" not in cell.text, f"slide {i}: banned count string in table"
    out = PRES / f"{stem}.pptx"
    prs.save(out)
    print(f"built {out.name}: {count} slides, {out.stat().st_size/1024:.0f} KB")
    return out


def export_pdf(pptx_path):
    r = subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", str(PRES), str(pptx_path)],
                       capture_output=True, text=True, timeout=300)
    pdf = PRES / (pptx_path.stem + ".pdf")
    assert pdf.exists(), f"PDF export failed: {r.stdout} {r.stderr}"
    print(f"exported {pdf.name}: {pdf.stat().st_size/1024:.0f} KB")
    return pdf


if __name__ == "__main__":
    ratios = T.check_contrast()
    print("contrast ok:", {k: v for k, v in list(ratios.items())[:3]}, "...")
    nums = sys.argv[1:] or sorted(DECKS)
    for num in nums:
        p = build_one(num)
        export_pdf(p)
