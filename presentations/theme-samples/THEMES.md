# Presentation Theme Samples — SOC & SIEM Fundamentals

Four theme options for the deck series, each shown as 3 sample slides (title with promo lockup, concept slide with table, code slide) using real series content. Pick one theme (or a mix: e.g. one theme for screen, Clean Light for print handouts) and the whole series can be rebuilt in it.

**Promo lockup on every title slide:** `THE BLUE TEAM FILES` kicker → deck title → `Red Team Revolution · by Rizwan Ahmed` → metric strip → repo footer. Content slides carry the footer brand `The Blue Team Files · Red Team Revolution`, the repo URL, and slide numbers.

**Accessibility:** every text/background pair in all four themes passes WCAG contrast ≥ 4.5:1 (asserted in the build; minimum ratios: A 6.79:1, B 7.30:1, C 4.72:1, D 5.47:1).

Files: `theme-samples.pptx` / `theme-samples.pdf` (12 slides) + `themeA-1-title.png` … `themeD-3-code.png` (slide images). Rebuild: `python3 build_samples.py`, then export PDF with LibreOffice and render PNGs with `pdftoppm`.

---

## Theme A — Midnight Ops (current, refined)

The existing series look, tightened: deep navy, cyan accent, clean sans. Calm, professional, unmistakably "night-shift SOC".

| Token | Hex |
|---|---|
| Background | `#0B1220` |
| Surface / cards | `#16213A` |
| Surface alt (table header) | `#1E2C4A` |
| Border | `#2A3A5C` |
| Text | `#E6EDF7` |
| Muted text | `#A9B6CC` |
| Accent (cyan) | `#22D3EE` |
| Code background | `#0A0F1A` |

- **Fonts:** Arial (headings + body), Liberation Mono (code, kickers, chips).
- **Best for:** screen presenting, YouTube/Instagram screenshots, the default series identity. Dark slides read well on phones and in dim rooms.
- **Trade-offs:** prints poorly (heavy ink, dark pages); on a bright projector in a lit room, dark backgrounds can wash out slightly.

## Theme B — Terminal Green

Near-black with matrix-green accents and monospace headings — a terminal/hacker feel that matches the subject matter (logs, shells, rules).

| Token | Hex |
|---|---|
| Background | `#050805` |
| Surface / cards | `#0D140D` |
| Surface alt | `#142114` |
| Border | `#1F3D24` |
| Text | `#E4F5E4` |
| Muted text | `#A7C4A7` |
| Accent (green) | `#4ADE80` |
| Code background | `#020402` |

- **Fonts:** Liberation Mono (headings, kickers, code), Arial (body).
- **Best for:** standing out in a feed of corporate decks; audiences who live in terminals; code-heavy decks (Detection Engineering, Wazuh).
- **Trade-offs:** the strongest "hacker" signal — great for community credibility, slightly less formal for corporate training buyers; mono headings are less compact, so long titles wrap sooner.

## Theme C — Clean Light

White/off-white with slate text and blue + amber accents — corporate/training feel. The only light theme; code panels stay dark for readability.

| Token | Hex |
|---|---|
| Background | `#FFFFFF` |
| Surface / cards | `#F1F5F9` |
| Surface alt | `#E2E8F0` |
| Border | `#CBD5E1` |
| Text | `#0F172A` |
| Muted text | `#475569` |
| Accent (blue) | `#2563EB` |
| Accent 2 (amber) | `#B45309` |
| Code background | `#0F172A` |

- **Fonts:** Arial (headings + body), Liberation Mono (code).
- **Best for:** printing and PDF handouts (minimal ink), bright rooms and weak projectors, corporate training and interview-prep audiences, accessibility for viewers who struggle with dark slides.
- **Trade-offs:** less distinctive on social feeds; dark code panels on white pages print as dark blocks (still legible, some ink cost).

## Theme D — Red Team Bold

Dark charcoal with red accents and strong uppercase headings — carries the Red Team Revolution brand directly.

| Token | Hex |
|---|---|
| Background | `#171717` |
| Surface / cards | `#262626` |
| Surface alt | `#333333` |
| Border | `#404040` |
| Text | `#F5F5F5` |
| Muted text | `#B5B5B5` |
| Accent (red) | `#F87171` |
| Code background | `#0A0A0A` |

- **Fonts:** Arial bold uppercase (headings), Arial (body), Liberation Mono (code, kickers).
- **Best for:** brand-led content where Red Team Revolution should be the hero (title/closing slides, social clips, conference talks); high-energy, memorable.
- **Trade-offs:** red carries "alert/danger" semantics — overuse can fight with content that uses red for severity; uppercase headings shout if every slide uses them, so this theme works best with restraint (titles + section heads only).

---

## Choosing

- **One theme everywhere:** A (Midnight Ops) is the safest all-rounder and matches the published decks; D is the boldest brand play.
- **Screen + print pair:** A or D for presenting, C re-rendered for handouts (same build, light tokens).
- **Code-heavy decks only:** B for Detection Engineering / Wazuh, A for the rest.

Dark vs light, in one line: dark themes win on screens, phones, and brand; light themes win on paper, bright rooms, and formal audiences.
