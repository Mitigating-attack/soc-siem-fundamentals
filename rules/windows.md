# Rule Pack — Windows

> Part 10 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Event IDs below are Windows Security log IDs unless stated otherwise (Sysmon IDs are marked as such).

## 1. Brute-force logon that succeeded

- **Detects:** Many failed logons for one account, followed by a successful logon from the same source address.
- **Why it matters:** A failed-password attack that *worked* means the attacker is inside. The success is what separates an attack from a forgotten password.
- **Log source & key fields:** Windows Security log. Event ID **4625** (logon failed) then **4624** (logon succeeded), same `username`, same `source_ip`, within a short window (e.g. 10 failures in 5 minutes, success within 10).
- **MITRE ATT&CK:** T1110.001 — Brute Force: Password Guessing.
- **False positives:** A user mistyping repeatedly then remembering the password; a helpdesk technician testing a reset password. Check whether the success came from the user's usual device and location.

## 2. Password spraying across many accounts

- **Detects:** Failed logons for *many different usernames* from one source address, with few failures per account.
- **Why it matters:** Spraying uses one common password against many accounts, staying below per-account lockout thresholds. Per-account rules miss it entirely — only a source-based count catches it.
- **Log source & key fields:** Windows Security log. Event ID **4625**, grouped by `source_ip`, counting *distinct* usernames (e.g. 10+ different accounts in 10 minutes), with low failures per account.
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying.
- **False positives:** A misconfigured application or script retrying a stale service-account password against many systems. Baseline the source first — scanners and management tools spray by design.

## 3. Logon with explicit credentials (RunAs / Pass-the-Hash indicator)

- **Detects:** A logon where credentials were supplied explicitly rather than by the interactive user — the pattern behind `runas`, PsExec, and pass-the-hash tools.
- **Why it matters:** Attackers use stolen password hashes to log on without knowing the password. The logon looks legitimate unless you notice *how* the credentials were presented.
- **Log source & key fields:** Windows Security log. Event ID **4648** (logon using explicit credentials), fields `SubjectUserName`, `TargetUserName`, `TargetServerName`, `ProcessName`. Correlate with a following **4624** of type 3 (network) or type 9 (NewCredentials).
- **MITRE ATT&CK:** T1078 — Valid Accounts; T1550.002 — Pass the Hash.
- **False positives:** Administrators using RunAs legitimately, backup software, and scheduled tasks running under service accounts. Allowlist known admin hosts and service accounts.

## 4. Logon with special privileges assigned

- **Detects:** A logon that was granted powerful privileges — the account holds rights such as debug, backup, or impersonation.
- **Why it matters:** Attackers target privileged accounts because one such logon gives them the keys to the environment. A special-privilege logon from an unusual source is a high-value signal.
- **Log source & key fields:** Windows Security log. Event ID **4672** (special privileges assigned to new logon), fields `SubjectUserName`, `PrivilegeList`, `source_ip`. Most useful when the account is *not* a known administrator.
- **MITRE ATT&CK:** T1078.002 — Valid Accounts: Domain Accounts.
- **False positives:** Legitimate administrator and service logons — this event fires constantly for admins. Filter to non-admin accounts, or alert only on first-seen source addresses.

## 5. Suspicious process creation (LOLBins)

- **Detects:** A process started from a known "living-off-the-land" binary — a legitimate Windows tool abused by attackers (e.g. `rundll32.exe`, `mshta.exe`, `regsvr32.exe`, `certutil.exe`, `wscript.exe`) with suspicious command-line arguments or unusual parent processes.
- **Why it matters:** Attackers avoid dropping malware by abusing tools already on the system. The binary is legitimate, so only the *context* — parent process, command line, location — gives it away.
- **Log source & key fields:** Windows Security log Event ID **4688** (process creation, needs command-line auditing enabled) or Sysmon Event ID **1** (better — always includes the full command line, parent image, and hashes). Key fields: `Image`, `CommandLine`, `ParentImage`, `User`.
- **MITRE ATT&CK:** T1218 — System Binary Proxy Execution; T1059.001 — PowerShell.
- **False positives:** IT tools and installers use the same binaries. The rule must look at the *arguments* (e.g. `rundll32` loading a DLL from a temp folder), not just the binary name.

## 6. PowerShell script-block logging

- **Detects:** PowerShell code being executed, including obfuscated or encoded commands, and commands run from suspicious parents.
- **Why it matters:** PowerShell is the attacker's Swiss Army knife on Windows — used for download, execution, credential theft, and persistence. Script-block logging records the actual code, even when it is encoded or built at runtime.
- **Log source & key fields:** Microsoft-Windows-PowerShell/Operational log, Event ID **4104** (script block logging), field `ScriptBlockText`. Also **4103** (module logging) and **400** (engine lifecycle). Key signals: `Invoke-Expression`, `-EncodedCommand`, `DownloadString`, `FromBase64String`, and commands launched by Office applications.
- **MITRE ATT&CK:** T1059.001 — PowerShell.
- **False positives:** Administrators' own automation scripts. Baseline approved scripts and alert on first-seen script content or on scripts launched by Word, Excel, or Outlook.

## 7. LSASS process access (credential dumping)

- **Detects:** A process opening LSASS (Local Security Authority Subsystem Service) with memory-read access — the step every credential-dumping tool must take to steal passwords and hashes from memory.
- **Why it matters:** LSASS holds the keys: plaintext-equivalent credentials, hashes, and Kerberos tickets. Reading its memory is the single most reliable early warning that credential theft is under way.
- **Log source & key fields:** Sysmon Event ID **10** (ProcessAccess), `TargetImage` = `lsass.exe`, `GrantedAccess` containing memory-read rights (e.g. `0x1010`, `0x1410`, `0x1438`, `0x143a`). `SourceImage` shows the offending process.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** Antivirus, EDR agents, and credential managers legitimately read LSASS. Allowlist known security products by their signed image path and hash.

## 8. New service installed

- **Detects:** A service being created on a system — a classic persistence method, since services start automatically at boot with the privileges they are given.
- **Why it matters:** Malware and attackers install services to survive reboots. A service installed outside a change window, or by an unusual process, is a strong persistence signal.
- **Log source & key fields:** Windows Security log Event ID **4697** (a service was installed) or System log Event ID **7045** (a service was installed in the system). Fields: `ServiceName`, `ServiceFileName`, `ServiceType`, `ServiceStartType`, `SubjectUserName`.
- **MITRE ATT&CK:** T1543.003 — Create or Modify System Process: Windows Service.
- **False positives:** Software installs, Windows updates, and IT tools create services constantly. Alert on services with binaries in user-writable folders (Temp, AppData, ProgramData) or with random-looking names.

## 9. Scheduled task created or updated

- **Detects:** A scheduled task being created or changed — another persistence method, and a common way to run malware on a timer or at logon.
- **Why it matters:** Scheduled tasks are quiet, legitimate-looking, and survive reboots. Attackers use them to re-launch payloads and to run code with SYSTEM privileges.
- **Log source & key fields:** Windows Security log. Event ID **4698** (a scheduled task was created), **4699** (deleted), **4700** (enabled), **4701** (disabled), **4702** (updated). Fields: `TaskName`, `TaskContent` (the command the task runs), `SubjectUserName`.
- **MITRE ATT&CK:** T1053.005 — Scheduled Task/Job: Scheduled Task.
- **False positives:** Applications and IT automation create tasks routinely. Focus on tasks whose command runs a script or binary from a temp folder, or tasks created by a user who doesn't normally create them.

## 10. New account created and added to an admin group

- **Detects:** A new local account being created and then added to a privileged group (Administrators, Domain Admins) — the classic backdoor account.
- **Why it matters:** Attackers create their own account so they can come back later even if the original stolen password is changed. The group addition is what makes the account dangerous.
- **Log source & key fields:** Windows Security log. Event ID **4720** (user account created) followed by **4732** (member added to a security-enabled local group) or **4728** (global group) / **4756** (universal group). Correlate on `TargetUserName` within a short window.
- **MITRE ATT&CK:** T1136.001 — Create Account: Local Account.
- **False positives:** Legitimate onboarding of new employees and IT staff. Correlate with HR/ticketing data where possible, and alert on accounts created outside business hours or by non-IT users.

## 11. Account lockout burst

- **Detects:** A sudden burst of account lockouts — many accounts locked in a short time, or one account locked repeatedly.
- **Why it matters:** Lockouts are the visible symptom of a password attack. A burst across many accounts means spraying; a burst on one account means targeted guessing or a denial-of-service against that user.
- **Log source & key fields:** Windows Security log. Event ID **4740** (a user account was locked out), fields `TargetUserName`, `CallerComputerName`. Count lockouts per source or per account in a window (e.g. 5+ lockouts in 10 minutes).
- **MITRE ATT&CK:** T1110.003 — Brute Force: Password Spraying; T1110.001 — Password Guessing.
- **False positives:** A user with a changed password on a phone that keeps retrying, or a service with a stale password. Check whether the lockouts come from one device or many.

## 12. Security audit log cleared

- **Detects:** The Windows Security log being cleared — an attacker destroying evidence.
- **Why it matters:** There is almost no legitimate reason to clear the Security log. When it happens during an incident, it is a deliberate attempt to hide what was done.
- **Log source & key fields:** Windows Security log. Event ID **1102** (the audit log was cleared), fields `SubjectUserName`, `SubjectDomainName`. Note: the event itself is written *after* the clear — it is the first record in the freshly emptied log — so it survives in the forwarded copy if logs are shipped to the SIEM in real time; another reason to forward logs rather than read them locally.
- **MITRE ATT&CK:** T1685.005 — Disable or Modify Tools: Clear Windows Event Logs.
- **False positives:** Very few. Occasionally an administrator clearing logs during troubleshooting — treat any occurrence as high severity and confirm with the admin.

## 13. Audit policy changed

- **Detects:** The audit policy being weakened — categories of auditing turned off, so future activity stops being recorded.
- **Why it matters:** Attackers turn off auditing before doing the things they don't want recorded. A policy change is often the first step of a longer intrusion, and it blinds every rule that depends on those events.
- **Log source & key fields:** Windows Security log. Event ID **4719** (system audit policy was changed), fields `SubjectUserName`, `Category`, `Subcategory`, `Changes`. Alert on any change that disables a subcategory.
- **MITRE ATT&CK:** T1685.001 — Disable or Modify Tools: Disable or Modify Windows Event Log.
- **False positives:** Legitimate Group Policy changes by administrators. Require a change ticket or an approved change window; anything outside those is an alert.

## 14. New external device connected

- **Detects:** A USB or other external device being connected — the entry point for removable-media attacks and a route for data theft.
- **Why it matters:** USB devices can carry malware into the network and carry data out. In environments that ban them, any connection is a policy violation; everywhere else, an unusual device on a server is suspicious.
- **Log source & key fields:** Windows System log. Event ID **6416** (a new external device was recognized by the system), fields `DeviceName`, `DeviceId`, `ClassName`. Correlate with file-access events on the same host for exfiltration checks.
- **MITRE ATT&CK:** T1091 — Replication Through Removable Media.
- **False positives:** Legitimate keyboards, mice, and headsets trigger this constantly on workstations. Scope the rule to servers and to storage-class devices, not to every USB device on every laptop.

## 15. Unapproved remote-access tool installed or run

- **Detects:** Installation or execution of a remote-access/remote-support tool (TeamViewer, AnyDesk, ScreenConnect-style agents, portable variants) on a workstation or server where that tool is not part of the approved software inventory.
- **Why it matters:** Attackers routinely install legitimate remote-access tools to keep persistent, hard-to-distinguish access — and flaws in these tools themselves get exploited (TeamViewer flaws have appeared in critical disclosures). An unapproved remote tool on a server is rarely innocent.
- **Log source & key fields:** EDR/process logs and software-inventory logs. Fields: `process_name`, `file_path`, `user`, `host`, parent process, network connections to the vendor's relay infrastructure. Alert on first-seen remote-tool binaries, especially on servers and when launched by a non-IT user.
- **MITRE ATT&CK:** T1219 — Remote Access Tools.
- **False positives:** IT support legitimately using approved tools. Maintain an approved-tool list with approved installer hashes and support accounts; alert on anything outside it, including portable copies in user folders.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the
same logic ports to any SIEM — only the query spelling changes. Write
each rule as: **source → filter → grouping/window → threshold →
severity**, then tune the threshold against your own baseline before
enabling alerting.

Example in Sigma style (platform-neutral; convert with your SIEM's
Sigma backend or translate by hand):

```yaml
title: Brute Force Logon Succeeded (Windows)
logsource: {product: windows, service: security}
detection:
  failed: {EventID: 4625}
  success: {EventID: 4624}
  condition: failed | count() by TargetUserName, IpAddress > 10
             followed-by success within 10m   # correlation-style pseudocode
level: high
```

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in
audit mode, allowlist known scanners/service accounts by identity (not
by disabling the rule), and measure the true-positive rate monthly —
a rule nobody trusts is a rule nobody reads (Guide 08).
