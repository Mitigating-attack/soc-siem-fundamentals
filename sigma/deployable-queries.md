# Deployable queries: 3 Entra/M365 rules + 2 Windows rules (Splunk, Sentinel, Elastic, Google SecOps)

Source repo: https://github.com/Mitigating-attack/soc-siem-fundamentals

**How these were produced (2026-12-16)**

- **[generated]**: output of `sigma convert` (sigma-cli 4.2.0, pySigma 2.5.0, pySigma-backend-splunk 3.2.0, pySigma-backend-elasticsearch 2.2.1). Pasted unchanged.
- **[hand-mapped]**: written by hand. The Kusto backend (0.4.5) could not pick a Sentinel table for these log sources, and the cloud rules have no stock Splunk/Elastic field-mapping pipeline. Every hand-mapped query is marked ⚠️ with the field assumptions you must check against your own data.
- **[hand-mapped YARA-L]**: Google SecOps versions are at the end of this file. All five are hand-written: the SecOps Sigma backend failed on 4 of 5 rules and produced uncompilable output for the 5th (details in that section).
- None of these queries has been run against live tenant data. Treat them as `experimental` until you have seen them fire on a test event.

The three Entra/M365 queries use the **corrected** rules in `out/sigma-upstream/`, not the originals. The originals had logic bugs (see `sigma-upstream/ASSESSMENT.md`). Wrong logic converted perfectly is still wrong.

---

## 1. Inbox rule that forwards mail and hides it

Source: `out/sigma-upstream/microsoft365_inbox_rule_forwarding_with_hiding_action.yml` (corrected from `sigma/entra-id/entra_mailbox_forwarding_rule.yml`)

> ⚠️ **Field mapping caveat:** Exchange inbox-rule cmdlets are logged in the **Microsoft 365 Unified Audit Log**, not Entra ID audit logs. The original rule pointed at `azure/auditlogs` and would never fire. `Parameters` is a list of `{Name, Value}` pairs. The queries below do a substring match on parameter names, so `-DeleteMessage $false` still matches.

**Splunk SPL** [generated, then the base search was added by hand ⚠️]
```spl
sourcetype="o365:management:activity" Workload=Exchange
(Operation IN ("New-InboxRule", "Set-InboxRule"))
(Parameters IN ("*ForwardTo*", "*ForwardAsAttachmentTo*", "*RedirectTo*"))
(Parameters IN ("*DeleteMessage*", "*SoftDeleteMessage*", "*MarkAsRead*", "*MoveToFolder*"))
```
⚠️ With the Splunk Add-on for Microsoft Office 365, the parameters arrive as the multivalue fields `Parameters{}.Name` / `Parameters{}.Value`. Replace `Parameters` with `Parameters{}.Name` if the generated form returns nothing.

**Microsoft Sentinel KQL** [hand-mapped ⚠️ `OfficeActivity` table, Office 365 connector]
```kql
OfficeActivity
| where OfficeWorkload == "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule")
| where Parameters has_any ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo")
| where Parameters has_any ("DeleteMessage", "SoftDeleteMessage", "MarkAsRead", "MoveToFolder")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

**Elastic (Lucene/KQL)** [generated, raw field names ⚠️]
```
(Operation:(New\-InboxRule OR Set\-InboxRule)) AND (Parameters:(*ForwardTo* OR *ForwardAsAttachmentTo* OR *RedirectTo*)) AND (Parameters:(*DeleteMessage* OR *SoftDeleteMessage* OR *MarkAsRead* OR *MoveToFolder*))
```
**Elastic EQL** [hand-mapped ⚠️ Elastic Microsoft 365 integration]
```eql
any where event.dataset == "o365.audit" and event.action in~ ("New-InboxRule", "Set-InboxRule")
  and (o365.audit.Parameters.ForwardTo != null or o365.audit.Parameters.ForwardAsAttachmentTo != null or o365.audit.Parameters.RedirectTo != null)
  and (o365.audit.Parameters.DeleteMessage != null or o365.audit.Parameters.SoftDeleteMessage != null
       or o365.audit.Parameters.MarkAsRead != null or o365.audit.Parameters.MoveToFolder != null)
```
⚠️ The integration flattens parameters into `o365.audit.Parameters.<Name>`. Check that this is true for your integration version before you rely on it.

---

## 2. Application consent that grants mail or file permissions

Source: `out/sigma-upstream/azure_app_consent_mail_or_file_permissions.yml` (corrected from `sigma/entra-id/entra_consent_grant.yml`)

> ⚠️ **Field mapping caveat:** The granted scopes are stored under `TargetResources[].modifiedProperties[]` (display name `ConsentAction.Permissions`). Every query below does a string match over the whole `TargetResources` blob. `Mail.Read` also matches `Mail.ReadBasic`, which is lower-risk.

**Splunk SPL** [generated ⚠️ add your own base search]
```spl
<your Entra audit-log base search, e.g. sourcetype="azure:monitor:aad" category=AuditLogs>
OperationName="Consent to application" Result="success"
(TargetResources IN ("*Mail.Read*", "*Mail.Send*", "*MailboxSettings.ReadWrite*", "*Files.Read.All*", "*Files.ReadWrite.All*", "*Sites.Read.All*", "*EWS.AccessAsUser.All*"))
```
⚠️ Field names depend on how Entra logs reach Splunk. Through Event Hub you will often see `properties.operationName`, `properties.result` and `properties.targetResources{}...`. Rename the fields to match.

**Microsoft Sentinel KQL** [hand-mapped, `AuditLogs` table]
```kql
AuditLogs
| where OperationName == "Consent to application" and Result =~ "success"
| where tostring(TargetResources) has_any ("Mail.Read", "Mail.Send", "MailboxSettings.ReadWrite",
        "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "EWS.AccessAsUser.All")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName), App = tostring(TargetResources[0].displayName)
| project TimeGenerated, Actor, App, TargetResources
```

**Elastic (Lucene/KQL)** [generated, raw field names ⚠️]
```
(OperationName:"Consent to application" AND Result:success) AND (TargetResources:(*Mail.Read* OR *Mail.Send* OR *MailboxSettings.ReadWrite* OR *Files.Read.All* OR *Files.ReadWrite.All* OR *Sites.Read.All* OR *EWS.AccessAsUser.All*))
```
**Elastic EQL**: not provided. EQL cannot match a value inside a nested array of objects (`target_resources[].modified_properties[]`) without ingest-time flattening, and I won't ship a query I know is invalid. Use this KQL with the Elastic Azure integration instead [hand-mapped ⚠️]:
```
event.dataset:azure.auditlogs and azure.auditlogs.operation_name:"Consent to application" and event.outcome:(success or Success)
```
Then filter the scopes in a second step: either add an ingest pipeline that copies `ConsentAction.Permissions` into a keyword field, or review the scopes by hand during triage. This is the least portable rule in the file.

---

## 3. Leaked credentials (Identity Protection)

Source: `out/sigma-upstream/do-not-submit/azure_identity_protection_leaked_credentials.yml` (corrected from `sigma/entra-id/entra_leaked_credentials_signin.yml`)

> ⚠️ **Logic fix:** Microsoft lists *Leaked credentials* as an **offline user-risk** detection. It is written to the risk-detection log, not as a risk event on a sign-in. The original rule (`signinlogs`, `riskEventTypes|contains`) is not the right source and is unlikely to fire. The queries below use the risk-detection data instead.

**Splunk SPL** [generated ⚠️ add base search for Identity Protection risk detections]
```spl
<your Entra risk-detection base search> riskEventType="leakedCredentials"
```

**Microsoft Sentinel KQL** [hand-mapped, `AADUserRiskEvents` table, Entra ID connector "User Risk Events"]
```kql
AADUserRiskEvents
| where RiskEventType == "leakedCredentials"
| project TimeGenerated, UserPrincipalName, RiskLevel, RiskState, DetectionTimingType, Source
```

**Elastic (Lucene/KQL)** [generated, raw field names ⚠️]
```
riskEventType:leakedCredentials
```
**Elastic EQL** [generated, raw field names ⚠️]
```eql
any where riskEventType:"leakedCredentials"
```
⚠️ Elastic: the ECS field name for this depends on how you ingest Identity Protection data (Graph API poller or Event Hub). I have **not verified** a stock integration field for it, so map `riskEventType` to your own index.

---

## 4. LSASS process access (Windows, Sysmon EID 10)

Source: `soc-siem-fundamentals/sigma/windows/win_lsass_process_access.yml`

> ⚠️ **Requires Sysmon** with a ProcessAccess (EID 10) config that includes `lsass.exe` as a target. Microsoft Defender for Endpoint does not log `GrantedAccess`, so there is no exact MDE equivalent.

**Splunk SPL** [generated with `-p splunk_windows -p splunk_sysmon_acceleration`, then the source/EventCode were added by hand ⚠️]
```spl
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
TargetImage="*\\lsass.exe" (GrantedAccess IN ("0x1010", "0x1410", "0x1438", "0x143a", "0x147a", "0x1fffff"))
NOT (SourceImage IN ("*\\csrss.exe", "*\\wininit.exe", "*\\services.exe", "*\\lsaiso.exe"))
| table _time, host, SourceImage, TargetImage, GrantedAccess, CallTrace, User
```
⚠️ The generated query had no source or EventCode restriction because the pipeline did not map `process_access`, so I added them. Change `source` to match your Sysmon input.

**Microsoft Sentinel KQL** [hand-mapped ⚠️ Sysmon collected via AMA into the `Event` table]
```kql
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 10
| extend TargetImage   = extract(@'<Data Name="TargetImage">([^<]*)<', 1, EventData),
         SourceImage   = extract(@'<Data Name="SourceImage">([^<]*)<', 1, EventData),
         GrantedAccess = extract(@'<Data Name="GrantedAccess">([^<]*)<', 1, EventData),
         CallTrace     = extract(@'<Data Name="CallTrace">([^<]*)<', 1, EventData)
| where TargetImage endswith @"\lsass.exe"
| where GrantedAccess in~ ("0x1010", "0x1410", "0x1438", "0x143a", "0x147a", "0x1fffff")
| where not(SourceImage has_any (@"\csrss.exe", @"\wininit.exe", @"\services.exe", @"\lsaiso.exe"))
| project TimeGenerated, Computer, SourceImage, TargetImage, GrantedAccess, CallTrace
```
⚠️ If you already deploy a Sysmon parser function, use it in place of the `extract()` calls.

**Elastic (Lucene/KQL)** [generated with `-p ecs_windows`]
```
(winlog.event_data.TargetImage:*\\lsass.exe AND (winlog.event_data.GrantedAccess:(0x1010 OR 0x1410 OR 0x1438 OR 0x143a OR 0x147a OR 0x1fffff))) AND (NOT (process.executable:(*\\csrss.exe OR *\\wininit.exe OR *\\services.exe OR *\\lsaiso.exe)))
```
**Elastic EQL** [generated with `-p ecs_windows`]
```eql
any where (winlog.event_data.TargetImage:"*\\lsass.exe" and (winlog.event_data.GrantedAccess like~ ("0x1010", "0x1410", "0x1438", "0x143a", "0x147a", "0x1fffff"))) and (not (process.executable like~ ("*\\csrss.exe", "*\\wininit.exe", "*\\services.exe", "*\\lsaiso.exe")))
```
⚠️ The pipeline maps `SourceImage` to `process.executable` but leaves `TargetImage` and `GrantedAccess` under `winlog.event_data.*`. Check that the mixed mapping matches your Winlogbeat/Agent data. Add `event.code:10` and a Sysmon channel filter to make the search cheaper.

---

## 5. Security audit log cleared (Windows EID 1102)

Source: `soc-siem-fundamentals/sigma/windows/win_audit_log_cleared.yml`

**Splunk SPL** [generated with `-p splunk_windows`]
```spl
source="WinEventLog:Security" EventCode=1102 | table SubjectUserName,SubjectDomainName
```
⚠️ If you ingest in XML, the source is `XmlWinEventLog:Security`.

**Microsoft Sentinel KQL** [hand-mapped, `SecurityEvent` table]
```kql
SecurityEvent
| where EventID == 1102
| project TimeGenerated, Computer, Account, SubjectUserName, SubjectDomainName
```

**Elastic (Lucene/KQL)** [generated with `-p ecs_windows`]
```
winlog.channel:Security AND event.code:1102
```
**Elastic EQL** [generated with `-p ecs_windows`]
```eql
any where winlog.channel:"Security" and event.code:"1102"
```
No mapping caveat: EID 1102 has the same meaning everywhere. The field gaps are only in the projected columns.

---

### Why these two Windows rules
- **LSASS access**: high-value (credential theft precedes most lateral movement), and specific enough to tune. It is also the repo's flagship worked example.
- **Audit log cleared**: one event ID, almost no legitimate use, and it converts cleanly to every backend. It is the safest rule to deploy on day one.

The backdoor-account correlation rule (`win_new_account_added_to_admin_group.yml`) is arguably stronger, but Sigma correlation rules only convert on some backends (not the Kusto backend used here), so it was left out of this file.

---

# Google SecOps (Chronicle): YARA-L 2.0 versions of the same 5 detections

> **Status: syntax-converted by hand, NOT tested on a live Google SecOps tenant.** None of these rules has been compiled in the SecOps rule editor or run as a retrohunt. Each rule marks with ⚠️ the UDM field assumptions you must confirm in UDM Search before you enable it. Standalone files are in `out/secops-yaral/*.yaral`. Each file carries the same status line in a header comment.

**Sigma backend check (2026-12-16).** A Google SecOps backend for pySigma exists (`pysigma-backend-secops`, listed by `sigma plugin list` as `secops`, state **devel**). It does not produce usable output for these rules:
- With sigma-cli 4.2.0 / pySigma 2.5.0, pip installs backend 0.1.4, which fails on import (`ImportError: DetectionItemTransformation`).
- Backend 1.0.0 requires pySigma 1.x, which sigma-cli 4.2.0 cannot load. I ran it directly through the pySigma 1.5.1 Python API with `secops_udm_pipeline`:
  - **4 of 5 rules failed** with `InvalidUDMFieldError`. The pipeline has no mapping for `Operation`, `OperationName`, `riskEventType`, or Sysmon `TargetImage`.
  - **1 of 5 converted** (audit log cleared). Its YARA-L would not compile as emitted: the rule name contains parentheses, a meta string spans several lines, it uses `conditions:` instead of `condition:`, and it compares the event ID as an unquoted number.

So **every SecOps rule below is hand-mapped**. None is backend output.

**Relation to the repo's existing SecOps pack.** `rules/google-secops.md` already has 14 YARA-L implementations, and three of them overlap with these rules (pack rules 5, 7 and 11). The versions here follow the **corrected** Sigma logic, so they differ from the pack:

| Detection | Pack rule | Difference in this version |
|---|---|---|
| Inbox rule forward + hide | 11 (forwarding to external) | Requires a hiding action as well. Covers `RedirectTo`/`ForwardAsAttachmentTo`. Drops `Set-Mailbox`. |
| App consent, mail/file scopes | none | New |
| Leaked credentials | none | New. Uses risk-detection data, not sign-ins. |
| LSASS access | 5 (any `PROCESS_OPEN` on lsass) | Adds the `GrantedAccess` mask filter and the Sigma system-process filter |
| Audit log cleared | 7 | Adds `metadata.log_type = "WINEVTLOG"` so 1102 events from other channels or products don't match |

How to deploy: paste the rule into the rule editor and run it as a **retrohunt over 30–90 days** before you turn on alerting, the same as the rest of the pack.

## S1. Inbox rule that forwards mail and hides it
⚠️ Assumes the `OFFICE_365` parser puts the inbox-rule parameters under `additional.fields["<ParameterName>"]`, the same convention as pack rule 11. If your parser stores them elsewhere, change those six lines. This version checks the *value* (`DeleteMessage = True`), so `-DeleteMessage $false` no longer matches. That is a small improvement on the substring match used in the Sigma/SPL versions.
```yara
rule secops_m365_inbox_rule_forward_and_hide {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Exchange Online inbox rule forwards or redirects mail and also hides it (delete, mark read or move)"
    severity = "High"
    mitre_attack_technique = "T1114.003"
    status = "experimental - not tested on a live tenant"

  events:
    $e.metadata.log_type = "OFFICE_365"
    $e.metadata.product_event_type = /^(New-InboxRule|Set-InboxRule)$/ nocase
    (
      $e.additional.fields["ForwardTo"] != "" or
      $e.additional.fields["ForwardAsAttachmentTo"] != "" or
      $e.additional.fields["RedirectTo"] != ""
    )
    (
      $e.additional.fields["DeleteMessage"] = /^true$/ nocase or
      $e.additional.fields["SoftDeleteMessage"] = /^true$/ nocase or
      $e.additional.fields["MarkAsRead"] = /^true$/ nocase or
      $e.additional.fields["MoveToFolder"] != ""
    )

  outcome:
    $risk_score = 85
    $principal_user = $e.principal.user.userid

  condition:
    $e
}
```

## S2. Application consent that grants mail or file permissions
⚠️ This is the least portable rule. It assumes `ConsentAction.Permissions` reaches `target.resource.attribute.labels` and that a failed consent sets `security_result.action` to BLOCK or FAIL. If your `AZURE_AD_AUDIT` parser drops `modifiedProperties`, delete the scope line and review the scopes by hand during triage (the same fallback as the Elastic version).
```yara
rule secops_entra_app_consent_mail_file_scopes {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "User or admin consented to an application that requests mail or file access scopes"
    severity = "Medium"
    mitre_attack_technique = "T1528"
    status = "experimental - not tested on a live tenant"

  events:
    $e.metadata.log_type = "AZURE_AD_AUDIT"
    $e.metadata.product_event_type = "Consent to application"
    not $e.security_result.action = "BLOCK"
    not $e.security_result.action = "FAIL"
    $e.target.resource.attribute.labels["ConsentAction.Permissions"] = /(Mail\.Read|Mail\.Send|MailboxSettings\.ReadWrite|Files\.Read\.All|Files\.ReadWrite\.All|Sites\.Read\.All|EWS\.AccessAsUser\.All)/ nocase

  outcome:
    $risk_score = 60

  condition:
    $e
}
```

## S3. Leaked credentials (Identity Protection risk detection)
⚠️ SecOps only sees these events if Identity Protection **risk detections** are ingested. Entra sign-in and audit logs alone do not contain them. Confirm with a UDM search for `leakedCredentials` before you rely on this rule.
```yara
rule secops_entra_leaked_credentials_risk_detection {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Entra ID Protection flagged a user's credentials as found in a known leak"
    severity = "High"
    mitre_attack_technique = "T1078.004"
    status = "experimental - not tested on a live tenant"

  events:
    (
      $e.metadata.product_event_type = /leakedCredentials/ nocase or
      $e.security_result.category_details = /leakedCredentials/ nocase
    )

  outcome:
    $risk_score = 80
    $leaked_user = $e.target.user.userid

  condition:
    $e
}
```

## S4. LSASS process access (Sysmon EID 10)
⚠️ Assumes `GrantedAccess` is preserved in `additional.fields`. If it isn't, delete that line. The rule then becomes pack rule 5, and the EDR/AV allowlist does the filtering.
```yara
rule secops_win_lsass_process_access_masks {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Process opened lsass.exe with an access mask used by credential-dumping tools"
    severity = "Critical"
    mitre_attack_technique = "T1003.001"
    status = "experimental - not tested on a live tenant"

  events:
    $e.metadata.event_type = "PROCESS_OPEN"
    $e.target.process.file.full_path = /\\lsass\.exe$/ nocase
    $e.additional.fields["GrantedAccess"] = /^0x(1010|1410|1438|143a|147a|1fffff)$/ nocase
    not $e.principal.process.file.full_path = /\\(csrss|wininit|services|lsaiso)\.exe$/ nocase

  outcome:
    $risk_score = 95
    $source_image = $e.principal.process.file.full_path

  condition:
    $e
}
```

## S5. Security audit log cleared (EID 1102)
⚠️ Assumes the Windows parser stores the event ID as the string `"1102"` in `metadata.product_event_type`. This is the rule most likely to work unchanged.
```yara
rule secops_win_security_audit_log_cleared {
  meta:
    author = "SOC & SIEM Fundamentals"
    description = "Windows Security audit log cleared (Event ID 1102)"
    severity = "High"
    mitre_attack_technique = "T1685.005"
    status = "experimental - not tested on a live tenant"

  events:
    $e.metadata.log_type = "WINEVTLOG"
    $e.metadata.product_event_type = "1102"

  outcome:
    $risk_score = 85

  condition:
    $e
}
```
