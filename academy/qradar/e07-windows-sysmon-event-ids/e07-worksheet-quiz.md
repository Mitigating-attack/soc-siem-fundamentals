# E07 — Worksheet & Quiz

**Lab file:** `lab.csv` (46 synthetic records, 2026-12-08 00:05:00 to 2026-12-08 09:07:00 (UTC, lab date 2026-12-08)). All data synthetic: internal 10.20.30.x, external TEST-NET (203.0.113.x / 198.51.100.x / 192.0.2.x), fictional users, .example domains.
**Goal:** classify burst vs spray vs service rhythm, link one session by Logon ID, verdict the process chain. Thresholds you cite must be labelled RECOMMENDED with rationale — tune in environment, never vendor-official.

## Part A — Measure first (counts, windows, shapes)
1. Count 4625 rows per user and per source. Which shape is svc-backup (14 failures, then success) and which is 10.20.30.88 (12 users, 1 failure each)? Name burst vs spray with the deciding field.
2. Link the 4624, 4672 and 4634 rows: which field joins them, what logon type, and why does 4672 raise priority?
3. svc-monitor: 8 successes, type 5, hourly, same host. Normal or abnormal — what three fields make it a rhythm, not an attack?

## Part B — Normal vs abnormal (benign look-alikes included)
4. SubStatus 0xC000006A on every burst/spray failure: what does it tell you, and what does it NOT prove?
5. 1102 at 02:28 after the svc-backup success: benign maintenance or evidence problem? List your next two actions before any verdict.
6. WINWORD.EXE -> powershell.exe -> external 443 vs explorer.exe -> chrome.exe: parent-first verdicts with one-line reasons.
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
Q1. 38 users, 1 failure each, 1 source, 10 minutes — burst or spray?
Q2. Which field links 4624 to its 4672?
Q3. 4732 adds a user to Administrators — local or domain?
Q4. 1102 at 02:28, admin says maintenance — your next two actions?
Q5. 4688 shows a process but no command line — is the host clean?

## Answer key
- Q1: Spray: many accounts, few failures each, one source. Burst is many failures on one account.
- Q2: Logon ID (same value on both rows; in the lab, 0x3E7A1).
- Q3: 4732 is local group membership on that host; domain group adds are 4728/4756 class events. In the lab the add is on DC-01, so scope still matters.
- Q4: Verify the change/maintenance record and who cleared it (account + source), and preserve/forward remaining evidence (other hosts, SIEM copy) before accepting benign.
- Q5: No: 4688 command-line capture is audit-policy/GPO dependent; absence of the field is a logging gap, not proof of benign. Check Sysmon 1.
- Lab check: 46 synthetic records, 2026-12-08 00:05:00 to 2026-12-08 09:07:00 (UTC, lab date 2026-12-08); recount Part A from lab.csv — your counts must match the file exactly before verdicts are marked.
