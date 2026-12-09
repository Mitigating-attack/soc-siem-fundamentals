# Contributing

Thanks for helping improve this learning material. This repository is built for beginners, and first-time contributors are genuinely welcome — a merged pull request here is real, citable open-source work.

## Your first PR in 10 minutes

1. **Pick an issue (2 min).** Browse the [good first issues](https://github.com/Mitigating-attack/soc-siem-fundamentals/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Each one names the exact file to create or edit and the acceptance criteria. Comment "I'd like to take this" so two people don't duplicate work.
2. **Copy the format (3 min).** For a Sigma conversion, copy any file in [`sigma/windows/`](sigma/windows/) as your template and follow the format spec in [`sigma/README.md`](sigma/README.md). For a rule correction, edit the pack file under [`rules/`](rules/) keeping the house format: Detects / Why it matters / Log source & key fields / MITRE ATT&CK / False positives.
3. **Validate (2 min).** Sigma files must parse and pass validation:
   ```bash
   pip install "sigma-cli==4.1.2"
   sigma check --fail-on-issues sigma/
   ```
   The same check runs in CI on every pull request that touches `sigma/`.
4. **Open the PR (3 min).** One rule or one fix per PR. In the description, say what you changed and how you verified it (vendor doc, MITRE page, or `sigma check` output). Explain any place you narrowed an explained rule.

That's it. Reviews aim to land within 24 hours, with specific, kind feedback — if a change needs work, you'll be told exactly what and why.

## What helps most

- **Corrections first:** wrong event IDs, stale platform notes, and broken links are the most valuable fixes. Cite the vendor doc or MITRE page you verified against.
- **Sigma conversions:** every explained rule without a Sigma file yet is a starter task (see the "conversion" issues). New packs (Email & Phishing, EDR & Ransomware) have no conversions yet.
- **New rules/questions:** follow the existing format (what it detects, why it matters, log source & fields, MITRE mapping, false positives). Vendor-neutral wording only, defensive content only.
- **Uncertainty:** mark anything you could not verify as `TODO-VERIFY` instead of guessing.
- Keep the beginner voice: explain jargon on first use.

## Rule IDs

Every rule has a stable ID in [`RULES_INDEX.md`](RULES_INDEX.md) (e.g. `SOC-WIN-007`). Reference the ID in issues and PRs so discussions stay unambiguous. New rules get the next free number in their pack, and the RULES_INDEX total and README counts are updated in the same PR.
