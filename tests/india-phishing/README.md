# India-lure phishing detector — test corpora

Labelled fixtures for `tools/india_phish_detector.py`, the reference implementation of the [India-lure phishing pack](../../rules/email-phishing-india-lures.md) (companion to Part 18)(../../rules/email-phishing-india-lures.md) (rules IN-PHISH-01…16). All samples are synthetic: fictional phone numbers (90000000xx range), fictional domains, invented message text modelled on publicly reported lure patterns.

## Running

```bash
python3 tests/india-phishing/run_tests.py tests/india-phishing/corpus.jsonl
python3 tests/india-phishing/run_tests.py tests/india-phishing/adversarial.jsonl
python3 tests/india-phishing/run_tests.py tests/india-phishing/holdout2.jsonl
# classify your own JSONL (fields: id, channel, sender, subject, body):
python3 tools/india_phish_detector.py your_messages.jsonl
```

## Measured results (2026-12)

| Corpus | Samples | Result | Notes |
|---|---|---|---|
| `corpus.jsonl` | 60 (30 malicious / 30 benign) | 30/30 caught, 0 false alarms | Development corpus; detector tuned against it |
| `adversarial.jsonl` | 20 (12 / 8) | 12/12, 0 false alarms | Independent evasion set (negation bypass, Hinglish, decoy official links, digital arrest); first run scored 0/12 with 8/8 false alarms, which drove the sender-trust redesign |
| `holdout2.jsonl` | 16 (10 / 6) | 10/10, 0 false alarms | Second independent set (QR-image lures, SIM-swap read-back, spaced/soft-hyphen brands, Devanagari mix, e-challan, co-brand header abuse); first blind run scored 0/10 with 2/6 false alarms, which drove rules 12–16 |

Combined regression: **96/96** (52 malicious, 44 benign), ~1–2 ms per message, stdlib-only.

## Honest limits

- Every corpus here is synthetic and the detector was revised after each independent set exposed a miss family. The blind first-run scores above are the realistic expectation for *novel* lure phrasings: keyword systems fail on families they have never seen. Treat these fixtures as a regression suite, not a production accuracy claim.
- Validate on your own reported-phish mailbox and inbound gateway traffic before enforcing; tune the official-domain and DLT-header maps to your brands and state transport portals.
- Keyword detection complements, never replaces, SPF/DKIM/DMARC (Part 18 rules 1–3), URL detonation, and user reporting.
