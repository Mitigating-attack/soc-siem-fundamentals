# Tools

## attack_layer.py — MITRE ATT&CK Navigator layer from the rule packs

Builds a Navigator layer JSON from the `**MITRE ATT&CK:**` lines in `rules/*.md`:
colour = number of rules per technique (documented coverage, not deployed coverage).

```bash
python3 tools/attack_layer.py . > coverage-layer.json
# ATT&CK Navigator -> Open Existing Layer -> Upload from local
```

Layer-format version should be checked against the current Navigator release
(verify current). Sub-technique scores do not roll up to parents automatically.

## india_phish_detector.py — India-lure phishing reference detector

Stdlib-only Python implementation of the 16 rules in `rules/email-phishing-india-lures.md` (companion pack to Part 18): KYC threats, UPI collect-request fraud, electricity-disconnect deadlines, courier/customs parcels, tax refunds, job/task fraud, APK installs, OTP solicitation, digital arrest, SIM-swap read-back, rewards/card-limit lures, wrong-transfer refunds, bank-details solicitation, and e-challan scams — in English, Hinglish, and mixed-script text. Verdicts carry per-rule evidence and a numeric score; sender trust (DMARC-aligned domain or registered DLT header) is the only downgrade path, and it never overrides secret/details solicitation or personal-number callbacks.

```bash
python3 tools/india_phish_detector.py messages.jsonl   # fields: id, channel, sender, subject, body
python3 tests/india-phishing/run_tests.py tests/india-phishing/corpus.jsonl
```

Measured results and limits: `tests/india-phishing/README.md`.
