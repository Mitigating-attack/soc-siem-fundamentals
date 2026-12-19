# E11 — Worksheet & Quiz

**Lab file:** `lab.csv` (24 synthetic records, 2026-12-08 15:00:00 to 2026-12-08 23:12:00 (UTC, lab date 2026-12-08)). All data synthetic: internal 10.20.30.x, external TEST-NET (203.0.113.x / 198.51.100.x / 192.0.2.x), fictional users, .example domains.
**Goal:** build the night-shift case: join sign-in, Drive and Defender into one timeline and verdict. Thresholds you cite must be labelled RECOMMENDED with rationale — tune in environment, never vendor-official.

## Part A — Measure first (counts, windows, shapes)
1. Join leah.marsh rows across sources in time order: sign-in, downloads, shares, Defender device evidence. Write the timeline.
2. Count MFA prompts for omar.q (denied vs approved) and the 21:xx sign-in failures by user/source: flood vs spray shapes.
3. External shares: partner.example vs unknown.example — counts, users, and which one an Approved_External_Domains reference set would silence.

## Part B — Normal vs abnormal (benign look-alikes included)
4. MFA satisfied + unmanaged device + laptop asleep at office: which single clue most weakens 'the real user did this', and why?
5. UBA risk alert on leah.marsh: lead or verdict? What two joins turn it into evidence?
6. svc-archive dormant 210 days signs in: benign look-alikes to rule out before escalation.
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
Q1. Sign-in log or audit log: where do you find 'Add member to role'?
Q2. Seven denied MFA prompts then one approval: which MITRE technique?
Q3. Name two records that can prove a bulk download benign.
Q4. Why is resetting the password not enough containment?
Q5. Name the three questions for every cloud identity alert.

## Answer key
- Q1: Audit log — it is a directory change, not an authentication event.
- Q2: T1621 Multi-Factor Authentication Request Generation (MFA fatigue), commonly associated.
- Q3: Approved change/project record for the data move, and managed-device + expected-location sign-in evidence (or data-owner approval).
- Q4: Existing session/refresh tokens can stay valid; revoke sessions/tokens and review grants, not just the password.
- Q5: Who logged in, from where/with what device, and what data moved (identity, device/location, data).
- Lab check: 24 synthetic records, 2026-12-08 15:00:00 to 2026-12-08 23:12:00 (UTC, lab date 2026-12-08); recount Part A from lab.csv — your counts must match the file exactly before verdicts are marked.
