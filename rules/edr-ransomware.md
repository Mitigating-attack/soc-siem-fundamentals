# Rule Pack — EDR & Ransomware Early Warnings

> Part 16 of the SOC & SIEM Fundamentals series. Each rule is explained, not just listed: what it detects, why it matters, the log source and key fields behind it, its MITRE ATT&CK mapping, and its false positives. Descriptions are platform-neutral — the same detection works in QRadar (AQL), Google SecOps (YARA-L), Microsoft Sentinel (KQL), or Splunk (SPL); only the query spelling changes. Log sources below are EDR telemetry (process, file, registry, network and service events), Sysmon, and Windows Security/System logs unless stated otherwise. Ransomware gives defenders a short window: the noisy preparation steps below usually fire minutes before encryption completes, so these rules favour fast, high-confidence signals over perfect coverage. Every threshold is a starting point to tune against your own baseline, not a magic number.

A note on response. Several rules in this pack describe activity that should trigger immediate host isolation under most incident-response playbooks (shadow-copy deletion, backup tampering, mass encryption behaviour). Detection without a rehearsed isolation step wastes the early warning. Pair each rule with the containment action your team has agreed in advance, and rehearse it.

## 1. Shadow copy deletion

- **Detects:** Deletion of Volume Shadow Copies — for example a process invoking `vssadmin delete shadows`, `wmic shadowcopy delete`, or PowerShell shadow-copy removal cmdlets — outside a maintenance window.
- **Why it matters:** Shadow copies are the fastest built-in recovery path after encryption. Ransomware deletes them first so victims cannot roll back files for free. In most environments this action has almost no legitimate everyday use.
- **Log source & key fields:** EDR process-creation telemetry or Sysmon Event ID **1** / Windows Security **4688** (with command-line auditing). Fields: `process_name`, `command_line` (contains `delete shadows`, `shadowcopy delete`, or equivalent), `parent_process`, `user`, `host`. Correlate with VSS service events (System log, source `VSS`) where available. Alert on any occurrence on servers; alert on workstations unless the user is a known backup administrator.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup software rotating snapshots and storage administrators performing maintenance. Allowlist the signed backup agent and its service account — not the command itself, because the same command typed interactively is exactly what you want to catch.

## 2. Mass file rename or extension change

- **Detects:** One process renaming many files in a short window, especially where file extensions change to a single new, previously unseen extension.
- **Why it matters:** Renaming is how most ransomware families mark encrypted files. A burst of renames across user folders is visible even when the encryption itself is too fast to inspect file by file.
- **Log source & key fields:** EDR file telemetry or Sysmon Event IDs **11** (FileCreate) and **23/26** (FileDelete / FileDeleteDetected), plus file-audit events where enabled. Fields: `process_name`, `file_path`, `target_extension`, `user`, `host`. Starting threshold: 50+ renames or extension changes by one process in 5 minutes, or 20+ files gaining the same new extension.
- **MITRE ATT&CK:** T1486 — Data Encrypted for Impact.
- **False positives:** Bulk photo/video organisation, archive extraction, software builds writing many outputs, and legitimate file-sync clients. Tune by process and folder: sync clients write to their own folders; ransomware walks Documents, Desktop, and mapped drives.

## 3. High-entropy file-write burst (encryption behaviour)

- **Detects:** A process rewriting many existing files in place with high-entropy content — the statistical fingerprint of encryption — across multiple directories.
- **Why it matters:** Encrypted data looks random. A word processor rewriting one document is normal; one process turning hundreds of documents, spreadsheets, and images into high-entropy blobs in minutes is encryption in progress, whatever the malware is called.
- **Log source & key fields:** EDR file telemetry with entropy or content-inspection features where available; otherwise approximate with Sysmon **11** plus file-modification counts per process. Fields: `process_name`, `file_path`, `entropy_score` (if the EDR provides it), files modified per minute, distinct directories touched. Starting threshold: 100+ existing files modified by one process in 5 minutes across 3+ directories.
- **MITRE ATT&CK:** T1486 — Data Encrypted for Impact.
- **False positives:** Disk-encryption tools, archive/compression jobs, database maintenance, and media transcoding. These are usually signed, scheduled, and confined to known folders — baseline them by signer and path.

## 4. Backup-agent tampering or backup-job deletion

- **Detects:** Stopping, uninstalling, or reconfiguring backup agents; deleting backup jobs, catalogs, or repositories; or mass deletion inside backup storage locations.
- **Why it matters:** Modern ransomware groups hunt backups before encrypting, because a victim with clean backups rarely pays. Tampering with the backup agent is an early warning that fires before the first file is encrypted.
- **Log source & key fields:** EDR process/service telemetry, Windows System log Event ID **7045** (service installed) and service-stop events, backup-platform audit logs (job deleted, repository modified, retention shortened). Fields: `process_name`, `service_name`, `backup_job_id`, `user`, `host`, action type. Alert on any backup-job or catalog deletion outside the backup console's own admin accounts.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery; T1562.001 — Impair Defenses: Disable or Modify Tools.
- **False positives:** Legitimate backup reconfiguration and retention-policy changes by backup administrators. Route changes through change tickets and alert on anything without one; the backup console's audit log is the source of truth for *who* made the change.

## 5. Antivirus or EDR service stopped

- **Detects:** Security product services (antivirus, EDR sensor, host firewall) being stopped, disabled, or set to manual/disabled start type.
- **Why it matters:** Attackers disable defences before running the noisy parts of an intrusion. A sensor going quiet on one host — especially a server — is rarely a coincidence.
- **Log source & key fields:** Windows System log service-control events, EDR health/tamper telemetry, Windows Security **4697** / System **7045** for service changes. Fields: `service_name`, `service_state`, `start_type`, `user`, `host`, `process_name` that requested the change. Also alert on sensor heartbeat loss: a host that stops reporting while still answering on the network.
- **MITRE ATT&CK:** T1562.001 — Impair Defenses: Disable or Modify Tools.
- **False positives:** Product upgrades, maintenance windows, and troubleshooting by IT. Tamper-protection features in modern EDRs block most unauthorised stops outright — when this rule fires despite tamper protection, treat it as high severity.

## 6. EDR tampering via vulnerable-driver load (BYOVD indicator)

- **Detects:** Loading of a known-vulnerable signed driver, or any new kernel driver loaded outside the approved driver inventory — the "bring your own vulnerable driver" technique used to kill EDR sensors from kernel level.
- **Why it matters:** Because the driver is legitimately signed, Windows loads it; the attacker then abuses its flaw to terminate protected security processes. The driver load is often the last visible step before the sensor dies.
- **Log source & key fields:** Sysmon Event ID **6** (DriverLoaded) or EDR driver-load telemetry. Fields: `driver_path`, `driver_hash`, `signer`, `signature_status`, `host`, `user`. Alert on drivers whose hashes appear on public vulnerable-driver blocklists (for example Microsoft's recommended driver block rules) and on any unsigned or first-seen driver on servers.
- **MITRE ATT&CK:** T1562.001 — Impair Defenses: Disable or Modify Tools; T1068 — Exploitation for Privilege Escalation.
- **False positives:** Legitimate hardware and peripheral driver installs. Maintain an approved-driver inventory by hash; new hardware rollouts should arrive through your device-management platform, not ad-hoc installs.

## 7. LSASS access from an unsigned or unusual process

- **Detects:** A process opening LSASS memory with read access where the requesting process is unsigned, lives in a user-writable folder, or has never accessed LSASS before on that host.
- **Why it matters:** Credential dumping from LSASS gives attackers passwords and tickets for lateral movement, which is how ransomware spreads from one workstation to the whole estate. The Windows pack (Rule 7) covers LSASS access generally; this rule is the EDR-tuned version that cuts noise by signer and prevalence.
- **Log source & key fields:** Sysmon Event ID **10** (ProcessAccess) or EDR process-access telemetry. Fields: `source_image`, `source_signer`, `target_image` (`lsass.exe`), `granted_access`, `call_trace`, `user`, `host`. Alert when `target_image` is LSASS, access includes memory-read rights, and the source is unsigned or first-seen.
- **MITRE ATT&CK:** T1003.001 — OS Credential Dumping: LSASS Memory.
- **False positives:** Antivirus and EDR agents, credential managers, and some single-sign-on components legitimately touch LSASS. Allowlist by signed image path and publisher, and re-check the allowlist when vendors update.

## 8. Process injection indicators

- **Detects:** One process creating a remote thread in another process, queueing asynchronous procedure calls into it, or writing executable memory into it — the mechanics of process injection and hollowing.
- **Why it matters:** Injection lets malware run inside trusted processes (browsers, `explorer.exe`, system services), inheriting their network access and reputation. It is a standard step before credential theft and ransomware staging.
- **Log source & key fields:** Sysmon Event ID **8** (CreateRemoteThread) and **10** (ProcessAccess with write/VM-operation access), or EDR injection telemetry. Fields: `source_image`, `target_image`, `granted_access`, `start_address`, `user`, `host`. High-confidence shape: an unsigned or user-folder process creating a remote thread in a signed system or browser process.
- **MITRE ATT&CK:** T1055 — Process Injection (including T1055.001 DLL Injection, T1055.002 Portable Executable Injection, T1055.012 Process Hollowing).
- **False positives:** Debuggers, profilers, accessibility tools, and some security products inject by design. These are identifiable by signer and by the small set of machines that run them; baseline per host role.

## 9. LOLBin abuse patterns

- **Detects:** Trusted Windows binaries used in attacker-typical ways — for example `certutil` downloading a file, `mshta` executing a remote script, `regsvr32` loading a remote scriptlet, or `rundll32` invoking an unusual export from a user-writable path.
- **Why it matters:** "Living off the land" binaries are signed by Microsoft, so naive allowlists wave them through. The *pattern* (binary + arguments + parent + network destination) is the detection, not the binary alone. The Windows pack Rule 5 introduces LOLBins; this rule adds the argument-level patterns EDR telemetry makes visible.
- **Log source & key fields:** EDR/Sysmon process creation (Sysmon **1**, Security **4688** with command lines) plus network-connection events (Sysmon **3**). Fields: `process_name`, `command_line`, `parent_process`, `destination_ip/hostname`, `user`. Alert on download-and-execute shapes: LOLBin with a URL argument followed by a network connection and a child process or file write.
- **MITRE ATT&CK:** T1218 — System Binary Proxy Execution; T1105 — Ingress Tool Transfer.
- **False positives:** Software installers, updaters, and admin scripts use these binaries legitimately. The network destination and parent process separate most abuse from administration: installers do not usually launch from Office documents or script hosts in temp folders.

## 10. Ransom-note file creation

- **Detects:** Creation of the same text/HTML/image file (for example `README.txt`, `HOW_TO_DECRYPT.html`, or a note with a ransom-style name) in many directories within minutes.
- **Why it matters:** Ransomware drops its note in every folder it encrypts. By the time notes appear, encryption is underway — but the note burst is unmistakable and still leaves time to isolate hosts that have not finished encrypting.
- **Log source & key fields:** EDR file telemetry or Sysmon **11** (FileCreate). Fields: `process_name`, `file_name`, `file_path`, `user`, `host`. Starting threshold: the same new filename created in 10+ distinct directories in 5 minutes by one process. Content inspection (ransom vocabulary, payment instructions, onion addresses) raises confidence further where your tooling supports it.
- **MITRE ATT&CK:** T1486 — Data Encrypted for Impact.
- **False positives:** Software installers dropping `README` files (usually one folder, signed process) and documentation deployments. The multi-directory burst by an unsigned process is the distinguishing shape.

## 11. Desktop wallpaper changed to a ransom message

- **Detects:** The desktop wallpaper registry value or wallpaper file being changed by a non-system process, especially to an image created moments earlier in a user folder.
- **Why it matters:** Many ransomware families set the wallpaper to their ransom note so the victim cannot miss it. It is a small, specific signal that corroborates the louder encryption rules.
- **Log source & key fields:** Sysmon Event IDs **12/13** (registry create/set) on the wallpaper values under `Control Panel\Desktop`, or EDR registry telemetry. Fields: `process_name`, `registry_key`, `new_value` (image path), `user`, `host`. Correlate with Rule 10 note creation on the same host within the same hour.
- **MITRE ATT&CK:** T1491.001 — Defacement: Internal Defacement.
- **False positives:** Users changing their own wallpaper, and corporate branding policies. Policy-driven changes come from system processes on a schedule; ransomware changes arrive with note files and rename bursts.

## 12. Boot-configuration tampering (recovery disabled)

- **Detects:** Boot configuration changes that disable recovery — for example `bcdedit` setting `recoveryenabled No` or `bootstatuspolicy ignoreallfailures`, or edits that force Safe Mode on next boot.
- **Why it matters:** Disabling Windows Recovery removes another rollback path, and forcing Safe Mode lets ransomware run where many EDR sensors do not. Both are preparation steps seen minutes before encryption.
- **Log source & key fields:** EDR/Sysmon process creation (Sysmon **1**, Security **4688**) with command lines containing `bcdedit` and recovery-related switches; registry telemetry on BCD keys where available. Fields: `process_name`, `command_line`, `parent_process`, `user`, `host`. Alert on any occurrence outside imaging/maintenance tooling.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery; T1547.009 — Boot or Logon Autostart Execution: Shortcut Modification (adjacent boot-tampering behaviour).
- **False positives:** OS imaging, dual-boot setup, and repair work by IT. These happen on known admin hosts during maintenance; anywhere else, treat as hostile until proven otherwise.

## 13. Backup catalog and recovery-data deletion

- **Detects:** Deletion of Windows backup catalogs and recovery data — for example `wbadmin delete catalog`, System Restore point removal, or deletion of backup files (`.bak`, backup VHDX/VHD images) at scale.
- **Why it matters:** Rule 1 covers shadow copies; this rule covers the other recovery layers attackers strip out in the same preparation pass. Any one of them firing is suspicious; two firing together is an incident.
- **Log source & key fields:** Process creation with `wbadmin`/`vssadmin`/`bcdedit` command lines (Sysmon **1**, Security **4688**), file-deletion telemetry (Sysmon **23/26**) filtered to backup extensions and paths. Fields: `process_name`, `command_line`, `file_path`, `user`, `host`. Starting threshold: any catalog-deletion command, or 20+ backup-file deletions in 10 minutes.
- **MITRE ATT&CK:** T1490 — Inhibit System Recovery.
- **False positives:** Backup rotation jobs deleting expired backups on schedule, from the backup service account. Distinguish by account and by whether deletions match the retention schedule.

## 14. Pre-encryption file discovery (mass enumeration)

- **Detects:** A process enumerating files and folders at scale — walking user directories, mapped drives, and shares, listing extensions — shortly before any encryption begins.
- **Why it matters:** Ransomware first maps what to encrypt. Mass enumeration is the earliest signal in this pack: it can fire while there is still time to isolate the host and lose nothing.
- **Log source & key fields:** EDR file-access telemetry (directory listing / file-open counts per process). Fields: `process_name`, `directories_accessed`, `files_listed`, `user`, `host`. Starting threshold: one unsigned or first-seen process touching 500+ files or 50+ directories in 10 minutes, especially across multiple drives or shares. Correlate forward: if Rules 2 or 3 fire on the same host within an hour, escalate immediately.
- **MITRE ATT&CK:** T1083 — File and Directory Discovery.
- **False positives:** Search indexing, antivirus full scans, backup jobs, and legitimate migration tools all enumerate files. They are signed, scheduled, and known — the alert shape is an unknown process doing it interactively.

## 15. Mass writes to network shares from one host

- **Detects:** A single host rapidly modifying or renaming files across one or more SMB shares — encryption spreading from a workstation into shared storage.
- **Why it matters:** Share encryption is how one infected laptop becomes an organisation-wide outage. The file server sees the pattern before most workstations report anything, making the server a high-value detection point.
- **Log source & key fields:** File-server audit logs (Windows Security **4663/4656** object access on shares, SMB server operational logs) or EDR telemetry on the server. Fields: `source_host`, `user`, `share_name`, `file_path`, operations per minute, distinct files modified. Starting threshold: 100+ file modifications or renames on a share in 5 minutes from one host/user.
- **MITRE ATT&CK:** T1486 — Data Encrypted for Impact; T1021.002 — Remote Services: SMB/Windows Admin Shares.
- **False positives:** Legitimate bulk migrations, project-folder reorganisations, and sync tools. These are usually announced, time-boxed, and performed by known accounts; anything else at this rate deserves a phone call to the user before it finishes.

## Implementing these rules

Every rule above is written against normalized fields (Guide 04), so the same logic ports to any SIEM — only the query spelling changes. Write each rule as: **source → filter → grouping/window → threshold → severity**, then tune the threshold against your own baseline before enabling alerting.

Two implementation notes specific to this pack:

1. **Isolation is part of the rule.** For Rules 1, 4, 5, 12, and 13 (recovery and defence tampering) and Rules 2, 3, 10, and 15 (encryption underway), agree the containment step in advance — typically EDR host isolation plus disabling the affected account — and wire the alert to it. An early warning nobody acts on is just a timestamped loss.
2. **Correlate across the pack.** Single signals have innocent explanations; the *sequence* does not. Discovery (Rule 14) → defence tampering (Rules 5–9) → recovery removal (Rules 1, 12, 13) → encryption (Rules 2, 3, 10, 15) on one host within an hour is ransomware until proven otherwise. A correlation rule over this pack is the highest-value rule you can build from it.

Tuning notes that apply pack-wide: baseline each rule for 1–2 weeks in audit mode, allowlist known backup/EDR tooling by signer and service account (not by disabling the rule), and measure the true-positive rate monthly — a rule nobody trusts is a rule nobody reads (Guide 08).
