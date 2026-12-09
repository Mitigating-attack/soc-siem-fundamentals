# Wazuh logtest fixtures — U1–U3

Sample log lines for the three worked examples in the [Wazuh platform guide](../../guides/siem-platforms/wazuh.md) §5 and [rules/wazuh.md](../../rules/wazuh.md) Rules 1–3. Feed each file to `wazuh-logtest` and compare the rule ID/level per line with the expected tables below.

> **Validation status:** XML well-formedness validated in-repo (2026-12); run wazuh-logtest on your version before production use. Record your exact Wazuh version (for example 4.14.x) with the results — base SIDs, frequency semantics and tag spellings drift across 4.x releases.

## Setup (once, on the manager)

1. Add the `fw-generic` decoder from Rule 3 to `/var/ossec/etc/decoders/local_decoder.xml`.
2. Create `/var/ossec/etc/lists/ti-bad-ips` (contents in Rule 3) and register `<list>etc/lists/ti-bad-ips</list>` inside `<ruleset>` in `/var/ossec/etc/ossec.conf`.
3. Add Rules 1–3 (IDs 100101–100103, 100111–100112, 100201–100202, 100301–100302) to `/var/ossec/etc/rules/local_rules.xml`.
4. Restart the manager so decoders, rules and the CDB list load:
   `systemctl restart wazuh-manager` (or your platform's equivalent).
5. Confirm the stock parents exist in your ruleset before testing:
   `grep -rn 'id="60122"\|id="60106"\|id="61603"\|id="5715"' /var/ossec/ruleset/rules/`

## Running logtest

Interactive (one session — correlation state persists between lines, which U1 depends on):

```bash
/var/ossec/bin/wazuh-logtest
```

Paste lines one at a time and read the three phases (pre-decoding → decoding → rule matching) after each.

Feed a whole fixture in one session:

```bash
/var/ossec/bin/wazuh-logtest < u1-windows-brute-force.log
```

If your version's logtest does not accept piped input cleanly, paste the lines interactively in file order, or use the dashboard's **Ruleset Test** (Server management) / the API `rule_test` endpoint with the same sequence. Do not restart the session mid-file: U1's composite rules count earlier matches *within the session*. Feed U1 lines promptly in sequence; if your version measures `timeframe` against test wall-clock time, a long pause between lines can age out the correlation window.

Docker single-node equivalent (adjust container name):

```bash
docker exec -i <wazuh-manager-container> /var/ossec/bin/wazuh-logtest < u1-windows-brute-force.log
```

## Fixtures and expected results

### `u1-windows-brute-force.log` — Windows 4625 ×10, then 4624

All lines: `svc-backup` from `203.0.113.9`, logon type 10, host `SRV-BACKUP01`.

| Line(s) | Input | Expected rule | Level | Meaning |
|---|---|---|---|---|
| 1–9 | 4625 failure | 100101 | 5 | Single remote logon failure |
| 10 | 4625 failure | 100102 | 10 | Brute-force pattern (10 in 300s, same user + source) |
| 11 | 4624 success | 100103 | 14 | Brute-force logon succeeded |

If line 10 does not produce 100102, check (in order): decoder fields `win.eventdata.ipAddress`/`targetUserName` were extracted; parent 60122 matched; frequency semantics on your version (some versions fire at frequency ±N — adjust `frequency` and re-test); lines were fed in one session without long pauses. Stock 60204 may also appear on failure lines — that is expected overlap, not a failure.

### `u1-ssh-brute-force.log` — SSH variant

Ten `Failed password` lines, then one `Accepted password`, same source/user.

| Line(s) | Input | Expected rule | Level |
|---|---|---|---|
| 1–9 | sshd failure | 5760 (stock) | 5 |
| 10 | sshd failure | 100111 (and/or stock 5763) | 10 |
| 11 | sshd success | 100112 (stock 40112 may also fire) | 14 |

### `u2-shadow-copy-deletion.log` — Sysmon EID 1

| Line | Input | Expected rule | Level |
|---|---|---|---|
| 1 | `vssadmin.exe Delete Shadows /all /quiet` | 100201 | 14 |
| 2 | `vssadmin.exe list shadows` (negative control) | not 100201 | — |

Line 2 must **not** produce 100201. If line 1 fails, confirm parent 61603 matched (Sysmon EID 1) and that `win.eventdata.commandLine` was decoded; if 100202 (level 0) appears instead, your test line's `parentImage` matched the backup-agent suppression — change the fixture's parent image, not the rule.

### `u3-ti-ip-match.log` — firewall syslog + CDB list

| Line | Input | Expected rule | Level | Why |
|---|---|---|---|---|
| 1 | ALLOW → 203.0.113.66 | 100302 | 12 | Exact CDB key match |
| 2 | ALLOW → 198.51.100.77 | 100302 | 12 | Subnet-prefix key `198.51.100.:` match |
| 3 | ALLOW → 192.0.2.10 | 100301 only | 3 | Not listed (192.0.2.44 is listed; .10 is not) |
| 4 | DENY from 203.0.113.66 | not 100302 | — | Rule chain starts at ALLOW (100301) |

If line 1 stops at 100301, the CDB list is not loaded: check the `<list>` registration in `ossec.conf`, the file path/permissions, and that the manager was restarted after the list was created. If no rule matches at all, check Phase 2 in logtest: decoder `fw-generic` must claim the line and populate `dstip`.

## Negative controls worth adding on your version

- U1 with the success from a *different* source IP → must stay at 60106/100101 levels, never 100103.
- U1 with 9 failures then success → no 100103 (below threshold; note this blind spot for privileged accounts).
- U3 with a `match_key_value` split (C2 vs scanner values) if you adopt severity splitting.

## Reporting results

For each fixture record: Wazuh version, date, per-line rule ID/level observed vs expected, and any local adjustments (frequency calibration, parent SID changes, tag spelling `same_srcip` vs `same_source_ip`). Update the validation-status line in the guide and pack once a version passes end to end.
