# Presentations

Slide decks that teach this repo's content, led by the [SIEM Platforms](../guides/siem-platforms/README.md) section. Terminal Green theme (near-black, matrix-green accents, monospace headings — see [theme-samples/THEMES.md](theme-samples/THEMES.md)), 16:9, speaker notes on every slide (each note ends with its guide source), PPTX + PDF per deck. Every deck opens with the series title lockup and carries the brand footer. Design spec: [DESIGN.md](DESIGN.md).

Decks 00–07 each include a **Concepts, with examples** section — parsing, normalization, enrichment, correlation, tuning, MITRE mapping and metrics explained with worked examples (real log lines, annotated rules, tuning numbers) before the detection deep-dives.

**The one rule:** slides say only what the guides say. Every number, date, field name and code line comes from a file in this repo; code and tables are pulled from the guides at build time, so decks cannot drift from the text.

## Deck index

| # | Deck | Audience | Slides | PPTX | PDF | Status |
|---|---|---|---|---|---|---|
| 00 | **Four SIEMs, One Job**: SIEM Platforms Overview & Comparison | Everyone; start here | 27 | [PPTX](00-siem-platforms-overview.pptx) | [PDF](00-siem-platforms-overview.pdf) | ✅ Built (Batch A pilot) |
| 01 | **Google SecOps**: UDM, YARA-L and Hunting Backwards | Analysts, detection engineers | 34 | [PPTX](01-google-secops.pptx) | [PDF](01-google-secops.pdf) | ✅ Built (Batch B) |
| 02 | **Google SecOps SOAR**: Where Detections Become Work | SOC leads, tier-2/3, SOAR engineers | 30 | [PPTX](02-google-secops-soar.pptx) | [PDF](02-google-secops-soar.pdf) | ✅ Built (Batch D) |
| 03 | **IBM QRadar (on-prem)**: Offenses, Building Blocks and AQL | QRadar operators, interviewees | 34 | [PPTX](03-ibm-qradar.pptx) | [PDF](03-ibm-qradar.pdf) | ✅ Built (Batch B) |
| 04 | **FortiSIEM**: A SIEM That Knows What Things Are | Fortinet estates, MSSPs | 33 | [PPTX](04-fortisiem.pptx) | [PDF](04-fortisiem.pdf) | ✅ Built (Batch C) |
| 05 | **Wazuh**: The Free SIEM You Can Test at Home | Students, home-labbers, SMBs | 35 | [PPTX](05-wazuh.pptx) | [PDF](05-wazuh.pdf) | ✅ Built (Batch C) |
| 06 | **The Detection Is the Idea**: One Rule, Five Dialects | Detection engineers, contributors | 30 | [PPTX](06-detection-engineering.pptx) | [PDF](06-detection-engineering.pdf) | ✅ Built (Batch D) |
| 07 | **From Repo to Offer**: SOC Career & Interview Prep | Job-seekers (L1/L2), career-switchers | 27 | [PPTX](07-soc-career-interview-prep.pptx) | [PDF](07-soc-career-interview-prep.pdf) | ✅ Built (Batch E) |
| 08 | **Thales Foundations**: Crypto + HSM | SOC analysts, security engineers, interviewees | 24 | [PPTX](08-thales-foundations-crypto-hsm.pptx) | [PDF](08-thales-foundations-crypto-hsm.pdf) | ✅ Built |
| 09 | **CipherTrust Manager in Practice**: Architecture, Use Cases, Implementation | Security engineers, SOC leads, interviewees | 31 | [PPTX](09-ciphertrust-manager-in-practice.pptx) | [PDF](09-ciphertrust-manager-in-practice.pdf) | ✅ Built |
| 10 | **Passwords to Passkeys**: Authentication — Every Login Method, the Attack That Broke It, and What Replaced It | SOC analysts, security engineers, interviewees | 34 | [PPTX](10-types-of-authentication.pptx) | [PDF](10-types-of-authentication.pdf) | ✅ Built |
| 11 | **DES to Post-Quantum**: Encryption — Every Mechanism, the Attack That Broke It, and What Replaced It | SOC analysts, security engineers, interviewees | 34 | [PPTX](11-encryption.pptx) | [PDF](11-encryption.pdf) | ✅ Built |

| 12–15 | **Atomic Red Team Ep1–Ep4**: Foundations · Lab Setup · Execution & Defense Evasion · Persistence, Discovery & Credential Access | SOC analysts, detection engineers | 30 each | [folder](atomic-red-team/) | [folder](atomic-red-team/) | ✅ Built |

Batches are reviewed against the guides before the next batch starts (DESIGN.md §5.1). Decks 00–07 ship as a **v1.2.0** release asset after final-PDF approval; the Thales decks (08–09) ship with **v1.3.0**; the Authentication (10) and Encryption (11) decks ship with later releases (vehicles to be confirmed at tagging). No release is tagged yet.

## How to use

- **Present:** open the PPTX (PowerPoint/LibreOffice) — speaker notes carry the narration and the source for every claim. The PDF is the same deck for sharing/printing; GitHub previews it inline.
- **Learn solo:** read the PDF with the matching guide open; notes name the guide section for each slide.
- **Teach:** each deck runs ~25–35 minutes at ~1 minute per slide; platform decks (01/03/04/05) share one skeleton so two decks can be compared slide by slide.

## Rebuild

```bash
cd presentations/build
pip install -r requirements.txt   # python-pptx
python3 build_all.py 00           # builds PPTX, runs checks, exports PDF via LibreOffice
```

Checks enforced at build: WCAG contrast ≥ 4.5:1 for every text/background pair; every slide's notes end with `Source:`; banned stale count strings never appear; code/tables extracted from the guides by heading (a missing heading fails the build).

## Licence

MIT — same as the repository (see [../LICENSE](../LICENSE)). Deck metadata carries no personal data; content is defensive (detection and response).
