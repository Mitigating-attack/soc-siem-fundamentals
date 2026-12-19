# E08 — Worksheet & Quiz

**Lab file:** `lab.csv` (31 synthetic records, 2026-12-08 02:40:00 to 2026-12-08 08:20:00 (UTC, lab date 2026-12-08)). All data synthetic: internal 10.20.30.x, external TEST-NET (203.0.113.x / 198.51.100.x / 192.0.2.x), fictional users, .example domains.
**Goal:** classify burst, spray and MFA fatigue, split Kerberos codes, join RADIUS to MFA. Thresholds you cite must be labelled RECOMMENDED with rationale — tune in environment, never vendor-official.

## Part A — Measure first (counts, windows, shapes)
1. Count MFA pushes for leah.marsh: denied vs approved, source, and the sign-in that followed. Name the pattern.
2. Split the DC-01 failures by code: 0x18 rows vs 0x6 rows — counts, users, and what each code means.
3. RADIUS rows: which are accept/reject, and which reject is an unknown user vs a wrong password?

## Part B — Normal vs abnormal (benign look-alikes included)
4. Correct password + 9 pushes + 1 approval: why is 'MFA satisfied' not the same as 'session trusted'?
5. svc-print NTLM success from 10.20.30.99: when is NTLM a finding and when is it a legacy baseline to record?
6. kiran.d 4771 with 9-minute clock skew: attack signal or benign look-alike? What do you check first?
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
Q1. 19 users, 23 failures, 1 source — burst or spray, and why?
Q2. 4771 code 0x18 versus 4768 code 0x6 — what does each mean?
Q3. Correct password, 9 pushes, 1 approval — name the pattern and technique.
Q4. Domain logon failures — which server's log do you open first?
Q5. A user is added to Domain Admins (4728) outside a change window — verdict path?

## Answer key
- Q1: Spray: failures spread across many accounts from one source; burst concentrates on one account.
- Q2: 0x18 = bad password for a real account (pre-authentication failed); 0x6 = unknown principal — the account does not exist.
- Q3: MFA fatigue / prompt flooding; MITRE ATT&CK T1621 Multi-Factor Authentication Request Generation, commonly associated.
- Q4: The domain controller that validated the logon (4768/4771/4776 live on the DC), then join endpoint/source evidence.
- Q5: Treat as high priority until verified: confirm actor, ticket and business need; a privileged-group add is never closed as routine without evidence.
- Lab check: 31 synthetic records, 2026-12-08 02:40:00 to 2026-12-08 08:20:00 (UTC, lab date 2026-12-08); recount Part A from lab.csv — your counts must match the file exactly before verdicts are marked.
