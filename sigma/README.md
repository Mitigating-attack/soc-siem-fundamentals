# Sigma Rules

Machine-readable [Sigma](https://github.com/SigmaHQ/sigma) conversions of the explained detections in this repository. The rule packs under [`../rules/`](../rules/) teach *why* each detection works; the Sigma files here give you a starting query you can convert into your own SIEM's language.

> **Read the explained rule first.** Every Sigma file links back to its pack rule, including the false positives and tuning notes. A Sigma rule converted blindly, without the tuning notes, will either drown your queue or miss the attack it was written for.

## What's here

| Folder | Coverage | Status |
|--------|----------|--------|
| [`windows/`](windows/) | Windows pack Rules 1–15 (brute force, spraying, explicit credentials, special privileges, LOLBins, PowerShell script blocks, LSASS access, new service, scheduled task, backdoor account, lockout burst, audit log cleared, audit policy changed, external device, remote-access tools) | Test — convert and tune before production use |
| [`entra-id/`](entra-id/) | Entra ID Rules 5, 6, 8, 12, 13 (legacy authentication, leaked credentials, OAuth consent grants, mailbox forwarding, Conditional Access changes) | Test — convert and tune before production use |
| *(planned)* | Linux, Email & Phishing, EDR & Ransomware packs; remaining Entra ID rules | Contributions welcome — see [CONTRIBUTING](../CONTRIBUTING.md) |

All rules carry `status: test`, pass `sigma check` with zero errors and zero validation issues, and convert cleanly to Splunk SPL with the `splunk_windows` pipeline (verified 2026-12-09; batch 2 (Windows 11–15 + Entra ID) re-verified 2026-12-09 with `sigma check`: 0 errors, 0 issues across all 20 files. Note: ATT&CK v20 renumbered the defense-impairment techniques (T1070.001 → T1685.005, T1562.001/.002 → T1685/T1685.001); Sigma tags carry the current IDs). That is honest labelling, not modesty: they are written against Sigma's standard field names and must be validated against your log onboarding (field names, Sysmon configuration, audit policy) before they can be trusted to alert.

## How Sigma conversion works

Sigma is a vendor-neutral rule format. You write the detection once, then convert it to your SIEM's query language with a backend:

```bash
# Install the Sigma CLI and a backend (example: Splunk)
pip install sigma-cli
sigma plugin install splunk

# Convert one rule
sigma convert -t splunk -p splunk_windows -p splunk_sysmon_acceleration sigma/windows/win_lsass_process_access.yml

# Convert the whole Windows folder
sigma convert -t splunk -p splunk_windows -p splunk_sysmon_acceleration sigma/windows/

# Other common targets
sigma convert -t microsoft_xdr sigma/windows/win_powershell_suspicious_scriptblock.yml
sigma convert -t lucene -p ecs_windows sigma/windows/win_suspicious_lolbin_process_creation.yml
```

Useful flags: `--without-pipeline` (see raw field mapping), `-f` for output format, and `sigma check` to validate rules before converting.

### Pipelines matter

Backends translate Sigma fields (e.g. `Image`, `TargetUserName`, `IpAddress`) into your SIEM's fields via *pipelines* (for Splunk: `splunk_windows`, `splunk_sysmon_acceleration`, `splunk_cim`; other backends ship their own — list them with `sigma list pipelines <backend>`). If a converted query references fields your onboarding does not produce, the fix is almost always in the pipeline or your field mapping — not in the rule. Check three things before blaming a rule:

1. **Is the log source onboarded?** `logsource` in each file states the dependency (Windows Security, Sysmon process creation/access, PowerShell Operational). No logs, no alerts — silently.
2. **Is the auditing enabled?** Rule 6 needs PowerShell script-block logging (Event ID 4104) turned on by policy; Rule 5 needs Sysmon Event ID 1 or Security 4688 *with command-line auditing*.
3. **Do the field names match?** Compare the converted query against one real event from your SIEM, field by field.

## Correlation rules

Three Windows files are **correlation rules** (multi-document YAML: base rules first, then a `correlation:` document that references them by `name`):

| File | Correlation type | Logic |
|------|------------------|-------|
| `win_brute_force_logon_succeeded.yml` | `temporal_ordered` | ≥10 failed logons (4625) then a success (4624), same user + source IP, within 10 min |
| `win_password_spraying.yml` | `value_count` | ≥10 *distinct* usernames failing from one source IP within 10 min |
| `win_new_account_added_to_admin_group.yml` | `temporal_ordered` | Account created (4720) then added to a privileged group (4732/4728/4756) within 1 h |

Correlation support varies by backend. Modern `sigma-cli` backends (Splunk, Microsoft XDR, Elasticsearch/Lucene with correlation support) convert these into native correlation searches; older backends may emit the base rules only. If your backend cannot convert a correlation, implement the same logic with your SIEM's native correlation/aggregation features — the pack text under `../rules/windows.md` describes the grouping, window, and threshold in platform-neutral terms precisely so you can do this by hand.

## Tuning checklist (apply to every rule)

1. **Run in audit mode for 1–2 weeks.** Count what it *would* have fired on before enabling alerting (Guide 08 covers the rule lifecycle).
2. **Allowlist by identity, not by disabling.** Known scanners, service accounts, EDR products, and admin hosts go into the `filter_*` selections with a comment saying *why* — future analysts need the reason.
3. **Confirm the enrichment joins.** Rules 4 and 10 explicitly depend on context Sigma cannot see alone (is this account a known admin? is that group privileged?). Wire those lookups in your SIEM.
4. **Measure monthly.** True-positive rate, alert volume, and time-to-triage. A rule nobody trusts is a rule nobody reads.
5. **Feed improvements back.** If you tune a threshold or fix a field mapping, open a pull request — the next beginner benefits from your baseline.

## Contributing a conversion

Pick any explained rule without a Sigma file yet, convert it, and open a PR:

- One rule per file, named `<pack>_<short_slug>.yml` (e.g. `linux_ssh_brute_force.yml`).
- Include: `title`, unique `id` (UUID), `status: test`, `description` (link the pack rule), `references` (MITRE + pack), `author`, `date`, `logsource`, `detection` with `condition`, `level`, `tags` (`attack.*`), and `falsepositives` copied from the explained rule.
- Validate: the file must parse as YAML and pass `sigma check`.
- Explain your field choices in the PR description — especially any place you narrowed the explained rule (e.g. adding a path filter) so reviewers can judge the trade-off.

See the open "conversion" issues for a starter list.
