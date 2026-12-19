# E09 — Worksheet & Quiz

**Lab file:** `lab.csv` (61 synthetic records, 2026-12-08 01:00:10 to 2026-12-08 10:15:00 (UTC, lab date 2026-12-08)). All data synthetic: internal 10.20.30.x, external TEST-NET (203.0.113.x / 198.51.100.x / 192.0.2.x), fictional users, .example domains.
**Goal:** find the error burst and the one success, join proxy + firewall witnesses, verdict the beacon. Thresholds you cite must be labelled RECOMMENDED with rationale — tune in environment, never vendor-official.

## Part A — Measure first (counts, windows, shapes)
1. Count web rows by status (404/401/200) for 203.0.113.45 and write the sequence in time order. Where is the one success?
2. WS-114 proxy rows: interval, bytes and destination of the repeating GETs; then the single POST — sizes compared.
3. Firewall rows for 198.51.100.23: denied ports vs the one allowed port. Fan-out, fan-in, or neither?

## Part B — Normal vs abnormal (benign look-alikes included)
4. 401 vs 403 vs 404 vs 500 in one line each — which one proves credentials were presented?
5. Beacon vs software update: three fields that separate the WS-114 pattern from the updates.example download.
6. TLS hides the path from the firewall: which log still names the user and destination, and what can it not see?
## Part C — Verdict + ticket
7. Verdict per shape/source (TP / FP / benign-TP / normal) with the deciding evidence in one line each.
8. Write the five-line ticket for the highest-priority shape, including a tuning note that does not blind the detection (narrow, owned, expiring exception only).

## Five-line ticket template (use for every lab verdict)
1. **What fired:** alert/offense name + ID + magnitude as shown.
2. **Scope:** users, sources, destinations, counts, time window with timezone.
3. **Evidence:** facts first, inference labelled, baseline/first-seen, pivots run, what was NOT checked.
4. **Verdict + action:** TP / FP / benign-TP, escalate or close, recommended action and owner.
5. **Tuning / escalation note:** fix (FP) or narrow, owned, expiring exception (benign-TP), or handoff needs (TP). Never a blanket allowlist; never paste secrets or unnecessary PII.

## Quiz (5 scenario questions — answers in key below)
Q1. 38 errors then 1 success from one source — close as scanning noise?
Q2. A proxy shows user + destination but the firewall shows only IP:443 — who is right?
Q3. 403 on /admin for a normal user — attack?
Q4. Small equal GETs every 60 seconds, same host — name the shape and first check.
Q5. One 8.45 MB POST upload after beaconing — what changes?

## Answer key
- Q1: No: denied-then-allowed changes priority; the success after probing is the row that matters — investigate what the 200 reached.
- Q2: Both: different witnesses. Proxy sees identity/destination, firewall sees the decision; join them, do not pick one.
- Q3: Not by itself: 403 means authenticated-but-not-allowed or forbidden path; verdict needs pattern, source and follow-on behaviour.
- Q4: Beaconing shape; first check destination reputation/allowlist and process owner before calling it C2 (T1071.001 commonly associated, not proof).
- Q5: Possible exfiltration joins the case: scope data, destination ownership and user role; escalate with bytes + destination evidence.
- Lab check: 61 synthetic records, 2026-12-08 01:00:10 to 2026-12-08 10:15:00 (UTC, lab date 2026-12-08); recount Part A from lab.csv — your counts must match the file exactly before verdicts are marked.
