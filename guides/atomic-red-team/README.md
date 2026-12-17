# Atomic Red Team — Detection Validation for SOC Analysts

A six-episode, definition-first series on using Atomic Red Team safely to prove whether your detections actually fire. Authorized, isolated lab only; synthetic examples; detection and response focus throughout.

## Episodes

| # | Episode | Deck | Speaker script |
|---|---|---|---|
| 01 | Ep1 — Atomic Red Team Foundations | [PDF](../../presentations/atomic-red-team/01-foundations.pdf) · [PPTX](../../presentations/atomic-red-team/01-foundations.pptx) | [ep1-speaker-script.md](01-foundations-speaker-script.md) |
| 02 | Ep2 — Lab Setup and Your First Atomic Test | [PDF](../../presentations/atomic-red-team/02-lab-setup-first-test.pdf) · [PPTX](../../presentations/atomic-red-team/02-lab-setup-first-test.pptx) | [ep2-speaker-script.md](02-lab-setup-first-test-speaker-script.md) |
| 03 | Ep3 — Execution and Defense Evasion Tests | [PDF](../../presentations/atomic-red-team/03-execution-defense-evasion.pdf) · [PPTX](../../presentations/atomic-red-team/03-execution-defense-evasion.pptx) | [ep3-speaker-script.md](03-execution-defense-evasion-speaker-script.md) |
| 04 | Ep4 — Persistence, Discovery and Credential Access Tests | [PDF](../../presentations/atomic-red-team/04-persistence-discovery-credential-access.pdf) · [PPTX](../../presentations/atomic-red-team/04-persistence-discovery-credential-access.pptx) | [ep4-speaker-script.md](04-persistence-discovery-credential-access-speaker-script.md) |

## How to use

1. Read the speaker script or watch the matching episode.
2. Open the deck (PDF for reading, PPTX for presenting).
3. Run only the benign-marker tests shown, in your own isolated lab, with written authorization.
4. Record detected vs missed, tune the detection, and re-test.

## Safety

- Never run atomics on production systems or systems you do not own.
- Isolate the lab network; snapshot before every test.
- Clean up and verify absence three ways after every test.
