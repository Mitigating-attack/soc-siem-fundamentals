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
    "01": ("deck_01", "01-google-secops", "Google SecOps: UDM, YARA-L and Hunting Backwards"),
    "02": ("deck_02", "02-google-secops-soar", "Google SecOps SOAR: Where Detections Become Work"),
    "03": ("deck_03", "03-ibm-qradar", "IBM QRadar (on-prem): Offenses, Building Blocks and AQL"),
    "04": ("deck_04", "04-fortisiem", "FortiSIEM: A SIEM That Knows What Things Are"),
    "05": ("deck_05", "05-wazuh", "Wazuh: The Free SIEM You Can Test at Home"),
    "06": ("deck_06", "06-detection-engineering", "The Detection Is the Idea: One Rule, Five Dialects"),
    "07": ("deck_07", "07-soc-career-interview-prep", "From Repo to Offer: SOC Career & Interview Prep"),
    "08": ("deck_08", "08-thales-foundations-crypto-hsm", "Thales Foundations: Crypto + HSM"),
    "09": ("deck_09", "09-ciphertrust-manager-in-practice", "CipherTrust Manager in Practice"),
    "10": ("deck_10", "10-types-of-authentication", "Authentication: Passwords to Passkeys"),
    "11": ("deck_11", "11-encryption", "Encryption: DES to Post-Quantum"),
}

SUBJECTS = {"08": "Key Management & HSM", "09": "Key Management & HSM", "10": "Authentication", "11": "Encryption"}


def build_one(num):
    mod_name, stem, title = DECKS[num]
    mod = importlib.import_module(mod_name)
    prs = Presentation()
    prs.slide_width = Inches(T.W)
    prs.slide_height = Inches(T.H)
    cp = prs.core_properties
    cp.author = "SOC & SIEM Fundamentals"
    cp.title = title
    cp.subject = SUBJECTS.get(num, "SIEM Platforms")
    count = mod.build(prs)
    # checks
    TARGETS = {"00": 27, "01": 34, "02": 30, "03": 34, "04": 33, "05": 35, "06": 30, "07": 27, "08": 24, "09": 31, "10": 34, "11": 34}
    assert count == TARGETS[num], f"slide count {count} != target {TARGETS[num]}"
    for i, slide in enumerate(prs.slides, 1):
        notes = slide.notes_slide.notes_text_frame.text
        assert "Source:" in notes, f"slide {i}: notes missing Source:"
        for shape in slide.shapes:
            if shape.has_text_frame:
                txt = shape.text_frame.text
                assert "151" not in txt and "181" not in txt, f"slide {i}: banned count string"
                for para in shape.text_frame.paragraphs:
                    for run in para.runs:
                        if run.font.name and "Mono" in run.font.name and len(run.text) > 115:
                            print(f"  WARN slide {i}: mono line {len(run.text)} chars may wrap: {run.text[:60]}…")
            if shape.has_table:
                for row in shape.table.rows:
                    for cell in row.cells:
                        assert "151" not in cell.text and "181" not in cell.text, f"slide {i}: banned count string in table"
    out = PRES / f"{stem}.pptx"
    prs.save(out)
    print(f"built {out.name}: {count} slides, {out.stat().st_size/1024:.0f} KB")
    return out


def export_pdf(pptx_path):
    import shutil, tempfile
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="lo-export-"))
    r = subprocess.run(["soffice", "-env:UserInstallation=file:///tmp/lo-profile-a", "--headless",
                        "--convert-to", "pdf", "--outdir", str(tmp), str(pptx_path)],
                       capture_output=True, text=True, timeout=300)
    tmp_pdf = tmp / (pptx_path.stem + ".pdf")
    assert tmp_pdf.exists(), f"PDF export failed: {r.stdout} {r.stderr}"
    pdf = PRES / (pptx_path.stem + ".pdf")
    shutil.copyfile(tmp_pdf, pdf)
    print(f"exported {pdf.name}: {pdf.stat().st_size/1024:.0f} KB")
    return pdf


if __name__ == "__main__":
    ratios = T.check_contrast()
    print("contrast ok:", {k: v for k, v in list(ratios.items())[:3]}, "...")
    nums = sys.argv[1:] or sorted(DECKS)
    for num in nums:
        p = build_one(num)
        export_pdf(p)
