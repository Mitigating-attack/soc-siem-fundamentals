# Google SecOps YARA-L 2.0: 5 deployable detections

**Status: syntax-converted by hand, NOT tested on a live Google SecOps (Chronicle) tenant.** These rules have not been compiled in the rule editor or run as a retrohunt. Each file's header comment lists the UDM field assumptions to check first.

| File | Detection | Source rule |
|---|---|---|
| `m365_inbox_rule_forward_and_hide.yaral` | Inbox rule forwards mail and hides it | corrected Sigma, `out/sigma-upstream/` |
| `entra_app_consent_mail_file_scopes.yaral` | App consent with mail/file scopes | corrected Sigma, `out/sigma-upstream/` |
| `entra_leaked_credentials_risk_detection.yaral` | Leaked credentials risk detection | corrected Sigma, `out/sigma-upstream/do-not-submit/` |
| `win_lsass_process_access.yaral` | LSASS access with dump access masks | `sigma/windows/win_lsass_process_access.yml` |
| `win_security_audit_log_cleared.yaral` | Security log cleared (EID 1102) | `sigma/windows/win_audit_log_cleared.yml` |

**Why these are hand-written.** A pySigma SecOps backend exists (`pysigma-backend-secops`, state *devel*), but it could not generate these rules on 2026-12-16:
- Backend 0.1.4 (the version pip resolves alongside sigma-cli 4.2.0) fails to import.
- Backend 1.0.0 requires pySigma 1.x. Run through the Python API, it failed on 4 of 5 rules (`InvalidUDMFieldError`). For the 5th (EID 1102), its YARA-L would not compile as emitted: an invalid rule name, a meta string spanning several lines, `conditions:` instead of `condition:`, and an unquoted event ID.

Deploy order: run a UDM Search to confirm each field assumption, then a 30–90 day retrohunt, then turn on alerting. The audit-log rule (S5) is the most likely to work unchanged. The consent rule (S2) is the least portable.

Full context and the equivalent Splunk, Sentinel and Elastic queries are in `../deployable-queries.md`.
