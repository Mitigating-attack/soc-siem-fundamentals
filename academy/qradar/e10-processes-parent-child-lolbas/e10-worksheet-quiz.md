# E10 — Worksheet & Quiz

**Lab file:** `lab.csv` (20 synthetic records, 2026-12-08 09:01:05 to 2026-12-08 11:04:00 (UTC, lab date 2026-12-08)). All data synthetic: internal 10.20.30.x, external TEST-NET (203.0.113.x / 198.51.100.x / 192.0.2.x), fictional users, .example domains.
**Goal:** build the WS-114 process tree, label LOLBAS rows, separate movement from patching. Thresholds you cite must be labelled RECOMMENDED with rationale — tune in environment, never vendor-official.

## Part A — Measure first (counts, windows, shapes)
1. Build the WS-114 tree from Sysmon rows: parent -> child -> network -> LSASS. Write the chain in order with times.
2. Count ADMIN$ rows per source (WS-207 vs PATCH-01): destinations each, user, ticket note. Same count — different verdicts, why?
3. List every signed-binary row and mark escalate/close with the deciding field (parent, path, network, ticket).

## Part B — Normal vs abnormal (benign look-alikes included)
4. certutil.exe from explorer.exe with no ticket vs msiexec.exe in a patch window: signed both — what separates them?
5. Sysmon 10 to lsass.exe by a first-seen accessor: why does one row outrank routine alerts, and what baseline could make it benign?
6. 5145 detailed share rows exist only because detailed auditing is on: what do you lose where it is off?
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
Q1. Spreadsheet launches a system binary — first question?
Q2. Signed binary, user-writable path — safe?
Q3. ADMIN$ fan-out from PATCH-01 in a change window vs WS-207 with no ticket?
Q4. LSASS access by the approved EDR agent every day vs unknown.exe once?
Q5. wmiprvse.exe -> cmd.exe as SYSTEM — what does the parent suggest?

## Answer key
- Q1: Parent: who launched it. Office -> shell/binary is abnormal family shape regardless of signature.
- Q2: No: signature proves publisher, not intent or path; signed does not mean safe (T1218 commonly associated).
- Q3: PATCH-01 = benign-TP/maintenance with ticket evidence; WS-207 = lateral-movement suspect (T1021.002 commonly associated) until verified.
- Q4: Known accessor = baseline; first-seen accessor = escalate — credential-access risk (T1003.001 commonly associated).
- Q5: Remote execution via WMI (T1047 commonly associated); find the source host/account that initiated it.
- Lab check: 20 synthetic records, 2026-12-08 09:01:05 to 2026-12-08 11:04:00 (UTC, lab date 2026-12-08); recount Part A from lab.csv — your counts must match the file exactly before verdicts are marked.
